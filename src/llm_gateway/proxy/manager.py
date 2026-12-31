"""代理管理程序：容量、子程序生命週期、逐段轉送與唯一結算（PRD 4.2）。從不接觸上游明文。"""

from __future__ import annotations

import asyncio
import multiprocessing
import threading
import time
from collections.abc import AsyncIterator
from contextlib import suppress
from dataclasses import dataclass, field
from multiprocessing import connection

import httpx

from ..common import log, strict_json
from ..common.errors import GatewayError, control_unavailable
from . import channel, worker

_SPAWN = multiprocessing.get_context("spawn")
_START_LOCK = threading.Lock()
CREDIT = 32


@dataclass(frozen=True)
class Settings:
    max_workers: int = 8
    max_waiting: int = 16
    queue_seconds: float = 2
    startup_seconds: float = 5
    idle_seconds: float = 30
    cancel_grace_seconds: float = 2
    stream_check_seconds: float = 5
    secure_memory_required: bool = True


class Capacity:
    def __init__(self, s: Settings):
        self._sem = asyncio.Semaphore(s.max_workers)
        self._s = s
        self.waiting = 0
        self.active = 0

    async def acquire(self) -> None:
        full = GatewayError(429, "capacity_exceeded", "目前處理量已滿，請稍後再試。")
        if self._sem.locked():
            if self.waiting >= self._s.max_waiting:
                raise full
            self.waiting += 1
            try:
                await asyncio.wait_for(self._sem.acquire(), self._s.queue_seconds)
            except TimeoutError:
                raise full from None
            finally:
                self.waiting -= 1
        else:
            await self._sem.acquire()
        self.active += 1

    def release(self) -> None:
        self.active -= 1
        self._sem.release()


class Control:
    """對 C 的 mTLS 用戶端。"""

    def __init__(self, url: str, ctx):
        self.client = httpx.AsyncClient(base_url=url, verify=ctx, timeout=10, trust_env=False)

    async def call(self, method: str, path: str, body: dict | None = None) -> dict:
        try:
            r = await self.client.request(
                method,
                path,
                content=strict_json.canonical(body) if body is not None else None,
                headers={"content-type": "application/json"},
            )
            data = r.json()
        except (httpx.HTTPError, ValueError) as exc:
            log.event("credential-proxy", "control_unreachable", path=path, error=type(exc).__name__)
            raise control_unavailable() from None
        if r.status_code != 200:
            raise GatewayError.from_body(r.status_code, data)
        return data


class Worker:
    """單一子程序與其私有管道。每個實例只使用一次。"""

    def __init__(self, request_id: str):
        self.rid = request_id
        self._conn, child = _SPAWN.Pipe(duplex=True)
        self._child = child
        self._proc = _SPAWN.Process(target=worker.main, args=(child,), daemon=True)
        self._queue: asyncio.Queue = asyncio.Queue()
        self._credit = threading.Semaphore(CREDIT)
        self._stop = threading.Event()
        self._seq = 0
        self._loop = asyncio.get_running_loop()
        self._reader: threading.Thread | None = None

    def _start(self, payload: bytes) -> None:
        with _START_LOCK:
            self._proc.start()
        self._child.close()
        self._conn.send_bytes(payload)

    async def start(self, job: dict) -> None:
        payload = strict_json.canonical(job)
        await asyncio.to_thread(self._start, payload)
        self._reader = threading.Thread(target=self._read, daemon=True)
        self._reader.start()

    def _read(self) -> None:
        """讀取管道；消費者落後時停止讀取，壓力經管道傳回上游（背壓）。"""
        raw = None
        while not self._stop.is_set():
            if not self._credit.acquire(timeout=0.2):
                continue
            try:
                while not self._conn.poll(0.2):
                    if self._stop.is_set():
                        return
                raw = self._conn.recv_bytes(channel.MAX_MESSAGE)
            except (EOFError, OSError):
                raw = None
            with suppress(RuntimeError):
                self._loop.call_soon_threadsafe(self._queue.put_nowait, raw)
            if raw is None:
                return

    async def receive(self, timeout: float) -> dict | None:
        """None 表示子程序已關閉管道。"""
        raw = await asyncio.wait_for(self._queue.get(), timeout)
        self._credit.release()
        if raw is None:
            return None
        msg = channel.decode(raw, self.rid, self._seq)
        self._seq += 1
        return msg

    def _alive(self) -> bool:
        # multiprocessing 在 start() 時會順手回收其他子程序；不與之互斥，
        # 兩個執行緒同時 waitpid 會讓已結束的程序被誤判為仍在執行
        with _START_LOCK:
            return self._proc.is_alive()

    def _join(self, timeout: float) -> bool:
        """等待結束；回傳是否已回收。"""
        end = time.monotonic() + timeout
        connection.wait([self._proc.sentinel], timeout)
        while self._alive():
            if time.monotonic() >= end:
                return False
            time.sleep(0.005)
        return True

    def _reap(self, grace: float) -> str:
        how = "exited"
        self._stop.set()
        if self._proc.pid is None:
            self._conn.close()
            self._child.close()
            return "not_started"
        with suppress(OSError, ValueError):
            self._conn.send_bytes(b"cancel")
        if not self._join(grace):
            how = "terminated"
            self._proc.terminate()
            if not self._join(1):
                how = "killed"
                self._proc.kill()
                self._join(5)
        if self._reader:
            self._reader.join(1)
        self._conn.close()
        with _START_LOCK:
            self._proc.close()
        return how

    async def close(self, grace: float) -> str:
        return await asyncio.to_thread(self._reap, grace)


_CLIENT_ERRORS = {
    "upstream_timeout": (504, "上游逾時，請依請求 ID 查詢狀態。"),
    "total_timeout": (504, "請求超過整體時限，請依請求 ID 查詢狀態。"),
    "upstream_rate_limited": (502, "上游限流，請依請求 ID 查詢狀態。"),
    "connect_failed": (502, "無法連線至上游，請求未送出。"),
    "kms_unavailable": (503, "金鑰服務暫時不可用，請求未送出。"),
    "credential_unavailable": (503, "供應商憑證目前不可用，請求未送出。"),
    "secure_memory_unavailable": (503, "代理安全檢查失敗，請求未送出。"),
    "worker_start_failed": (503, "代理暫時無法處理請求，請求未送出。"),
}


def client_error(code: str) -> GatewayError:
    if code in _CLIENT_ERRORS:
        status, message = _CLIENT_ERRORS[code]
        return GatewayError(status, code, message)
    if code.startswith("upstream_"):
        return GatewayError(502, code, "上游回應失敗，請依請求 ID 查詢狀態。")
    if code in ("invalid_api_key",):
        return GatewayError(401, code, "憑證無效、已到期或已撤銷。")
    if code in ("access_suspended", "ticket_mismatch", "ticket_expired", "ticket_invalid"):
        return GatewayError(403, code, "授權已失效，請求未送出。")
    return GatewayError(503, code, "控制服務已停止此請求。")


@dataclass
class Job:
    """一筆已預留的推論。獨立於 HTTP 連線執行，用戶斷線仍會完成取消與結算。"""

    request_id: str
    start: dict
    total_seconds: float
    control: Control
    settings: Settings
    events: asyncio.Queue = field(default_factory=lambda: asyncio.Queue(CREDIT))
    cancelled: asyncio.Event = field(default_factory=asyncio.Event)
    stop_reason: str | None = None
    chars: int = 0

    def cancel(self, reason: str) -> None:
        if not self.cancelled.is_set():
            self.stop_reason = reason
            self.cancelled.set()

    async def stream(self) -> AsyncIterator[dict]:
        while True:
            ev = await self.events.get()
            yield ev
            if ev["t"] in ("final", "error"):
                return

    async def _emit(self, ev: dict) -> None:
        """用戶端太慢時等待；已取消則不再等待。"""
        if self.cancelled.is_set() and ev["t"] == "delta":
            return
        put = asyncio.ensure_future(self.events.put(ev))
        stop = asyncio.ensure_future(self.cancelled.wait())
        await asyncio.wait({put, stop}, return_when=asyncio.FIRST_COMPLETED)
        stop.cancel()
        if not put.done():
            put.cancel()

    async def _watch_control(self) -> None:
        failures = 0
        while True:
            # 首次失敗後 1 秒即複查，C 失聯時不讓串流多跑一整個週期
            await asyncio.sleep(1 if failures else self.settings.stream_check_seconds)
            try:
                # 每 8 個字元估 1 Token 為刻意偏低的估計，只用來發現輸出上限被忽略
                verdict = await self.control.call(
                    "POST",
                    "/data/v1/stream-check",
                    {"request_id": self.request_id, "output_token_estimate": self.chars // 8},
                )
                failures = 0
                if not verdict["continue"]:
                    self.cancel(verdict["reason"])
                    return
            except GatewayError:
                failures += 1
                if failures >= 2:
                    self.cancel("control_unavailable")
                    return

    async def _next(self, w: Worker, timeout: float) -> dict | None:
        recv = asyncio.ensure_future(w.receive(timeout))
        stop = asyncio.ensure_future(self.cancelled.wait())
        try:
            await asyncio.wait({recv, stop}, return_when=asyncio.FIRST_COMPLETED)
            if recv.done():
                return recv.result()
            return {"t": "error", "code": self.stop_reason or "cancelled", "not_sent": False}
        finally:
            for t in (recv, stop):
                t.cancel()
            await asyncio.gather(recv, stop, return_exceptions=True)

    async def run(self) -> dict:
        deadline = time.monotonic() + self.total_seconds
        presend = False
        watcher = None
        w = Worker(self.request_id)
        last: dict = {"t": "error", "code": "worker_failed", "not_sent": False}
        try:
            try:
                await w.start(self.start)
                first = await self._next(w, self.settings.startup_seconds)
                if first is None or first["t"] not in ("ready", "error"):
                    raise channel.ChannelError
                if first["t"] == "error":
                    last = first
                    return last
            except (OSError, TimeoutError, channel.ChannelError):
                last = {"t": "error", "code": "worker_start_failed", "not_sent": True}
                return last
            while True:
                left = deadline - time.monotonic()
                # 子程序自行處理閒置逾時；此處多留數秒作為卡死保護
                wait = min(left, self.settings.idle_seconds + 10)
                try:
                    msg = await self._next(w, max(wait, 0.01))
                except TimeoutError:
                    code = "total_timeout" if left <= self.settings.idle_seconds + 10 else "upstream_timeout"
                    last = {"t": "error", "code": code, "not_sent": False}
                    return last
                if msg is None:
                    return last
                kind = msg["t"]
                if kind == "presend":
                    presend = True
                    watcher = asyncio.create_task(self._watch_control())
                    continue
                if kind in ("final", "error"):
                    last = msg
                    return last
                if kind == "delta":
                    self.chars += len(msg["text"])
                await self._emit(msg)
        except channel.ChannelError:
            last = {"t": "error", "code": "worker_failed", "not_sent": False}
            return last
        finally:
            if watcher:
                watcher.cancel()
            # 先確認子程序已終止，再回報送出狀態
            try:
                how = await w.close(self.settings.cancel_grace_seconds)
            except Exception as exc:  # noqa: BLE001 - 回收異常不可讓用戶端無限等待或漏掉結算
                how = "reap_failed"
                log.event("credential-proxy", "worker_reap_failed", error=type(exc).__name__)
            await self._finish(last, presend, how)

    async def _finish(self, last: dict, presend: bool, how: str) -> None:
        if last["t"] == "final":
            usage = last["usage"]
            settle = {
                "outcome": "completed" if usage else "unknown",
                "reason": last["finish"] if usage else "usage_missing",
                "usage": usage,
            }
        else:
            not_sent = last["not_sent"] or not presend
            settle = {"outcome": "not_sent" if not_sent else "unknown", "reason": last["code"], "usage": None}
        await self._emit_final(last)
        await self._settle(settle)
        log.event(
            "credential-proxy",
            "request_finished",
            request_id=self.request_id,
            outcome=settle["outcome"],
            reason=settle["reason"],
            worker=how,
        )

    async def _emit_final(self, last: dict) -> None:
        # 消費者可能已離線，佇列滿時丟棄未讀片段以放入終止事件
        if self.cancelled.is_set():
            while self.events.full():
                self.events.get_nowait()
        await self.events.put(last)

    async def _settle(self, body: dict) -> None:
        body = {"request_id": self.request_id, **body}
        for delay in (0, 0.5, 2, 5):
            await asyncio.sleep(delay)
            try:
                await self.control.call("POST", "/data/v1/settle", body)
                return
            except GatewayError as exc:
                if exc.status != 503:
                    break
        # C 的定期掃描會把未結算請求轉為待查並保留預留
        log.event("credential-proxy", "settlement_deferred", request_id=self.request_id)
