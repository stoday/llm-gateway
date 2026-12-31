"""一次性子程序：核銷、解密、單次推論、回傳、退出（PRD 4.2）。

模組載入無副作用。每個直譯器最多送出一次上游推論，不重試、不重新導向、不使用環境代理。
"""

from __future__ import annotations

import asyncio
import base64
import os
import secrets
import ssl
import sys
import threading

if "httpx" not in sys.modules:
    # httpx 的命令列介面會載入 click 與 pygments，子程序用不到
    sys.modules["httpx._main"] = None  # type: ignore[assignment]
import httpx
from cryptography.exceptions import InvalidTag

from ..common import strict_json
from ..common.tls import TLSFiles, client_context
from . import adapter, channel, envelope
from .secure_memory import LockedBuffer, SecureMemoryError, harden_process

MAX_UPSTREAM_BYTES = 16 * 1024 * 1024


class Failure(Exception):
    def __init__(self, code: str, not_sent: bool):
        super().__init__(code)
        self.code = code
        self.not_sent = not_sent


class Link:
    """管道寫入端；序號單調遞增。"""

    def __init__(self, conn, request_id: str):
        self.conn, self.rid, self.seq = conn, request_id, 0

    def send(self, kind: str, **fields) -> None:
        self.conn.send_bytes(channel.encode(kind, self.rid, self.seq, **fields))
        self.seq += 1

    def text(self, value: str) -> None:
        for i in range(0, len(value), channel.TEXT_CHUNK):
            self.send("delta", text=value[i : i + channel.TEXT_CHUNK])


def _client(verify, timeout: httpx.Timeout) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        verify=verify,
        timeout=timeout,
        trust_env=False,
        follow_redirects=False,
        transport=httpx.AsyncHTTPTransport(verify=verify, retries=0, trust_env=False),
    )


async def _control(client: httpx.AsyncClient, path: str, body: dict) -> dict:
    try:
        r = await client.post(
            path, content=strict_json.canonical(body), headers={"content-type": "application/json"}
        )
        data = strict_json.loads(r.content)
    except (httpx.HTTPError, strict_json.StrictJSONError):
        raise Failure("control_unavailable", False) from None
    if r.status_code != 200:
        code = data.get("error", {}).get("code") if isinstance(data, dict) else None
        raise Failure(code if isinstance(code, str) else "control_unavailable", False)
    return data


async def _unwrap(job: dict, sealed: dict, context: bytes, ctx: ssl.SSLContext) -> bytearray:
    """以短期工作負載身分呼叫 KMS；每筆請求最多一次解密。"""
    kms = job["kms"]
    try:
        async with _client(ctx, httpx.Timeout(5)) as c:
            t = await c.get(kms["token_url"], headers={"Metadata-Flavor": "Google"})
            t.raise_for_status()
            r = await c.post(
                f"{kms['base_url']}/v1/{sealed['kms_key']}:decrypt",
                json=envelope.kms_body("ciphertext", bytes.fromhex(sealed["wrapped_dek"]), context),
                headers={"Authorization": f"Bearer {t.json()['access_token']}"},
            )
            r.raise_for_status()
            return bytearray(base64.b64decode(r.json()["plaintext"]))
    except (httpx.HTTPError, KeyError, ValueError):
        raise Failure("kms_unavailable", True) from None


def _status_failure(status: int) -> Failure:
    if status == 429:
        return Failure("upstream_rate_limited", False)
    return Failure("upstream_error", False)


async def _events(resp: httpx.Response):
    """逐事件產生 SSE data 內容；限制單一事件與總量。"""
    buf, total = b"", 0
    async for part in resp.aiter_raw():
        total += len(part)
        buf += part
        if total > MAX_UPSTREAM_BYTES:
            raise Failure("upstream_response_too_large", False)
        buf = buf.replace(b"\r\n", b"\n")
        while b"\n\n" in buf:
            block, buf = buf.split(b"\n\n", 1)
            lines = [ln[5:].lstrip(b" ") for ln in block.split(b"\n") if ln.startswith(b"data:")]
            if lines:
                yield b"\n".join(lines).decode("utf-8")


async def _read_stream(resp: httpx.Response, link: Link) -> None:
    finish = usage = None
    async for data in _events(resp):
        if data == "[DONE]":
            break
        text, f, u = adapter.parse_event(data)
        finish, usage = f or finish, u or usage
        if text:
            link.text(text)
    if finish is None:
        raise Failure("upstream_stream_interrupted", False)
    link.send("final", finish=finish, usage=usage)


async def _read_json(resp: httpx.Response, link: Link) -> None:
    body = bytearray()
    async for part in resp.aiter_raw():
        body += part
        if len(body) > MAX_UPSTREAM_BYTES:
            raise Failure("upstream_response_too_large", False)
    text, finish, usage = adapter.parse_response(bytes(body))
    link.text(text)
    link.send("final", finish=finish, usage=usage)


async def _infer(job: dict, link: Link) -> None:
    instance = f"{os.getpid()}-{secrets.token_hex(8)}"
    endpoint, body = job["endpoint"], job["body"]
    # 指紋依「實際將送出的位元組」重算，不採用父程序提供的值
    payload = strict_json.canonical(body)
    actual = adapter.fingerprint(endpoint["id"], strict_json.loads(payload))
    control_ctx = client_context(TLSFiles(**job["control"]["tls"]))
    timeout = httpx.Timeout(job["read_timeout"], connect=5, write=30, pool=5)

    with LockedBuffer(job["secure_memory_required"]) as locked:
        async with _client(control_ctx, httpx.Timeout(10)) as raw_control:
            raw_control.base_url = job["control"]["url"]
            granted = await _control(
                raw_control,
                "/data/v1/redeem",
                job["binding"]
                | {
                    "request_id": link.rid,
                    "ticket": job["ticket"],
                    "fingerprint": actual,
                    "worker_instance": instance,
                },
            )
            sealed = granted["secret"]
            if (sealed["provider"], sealed["endpoint_id"]) != (endpoint["provider"], endpoint["id"]):
                raise Failure("credential_unavailable", True)
            context = envelope.aad(
                sealed["environment"], sealed["provider"], sealed["endpoint_id"], sealed["version"]
            )
            upstream_ctx = ssl.create_default_context(cafile=endpoint.get("ca_file"))
            kms_ca = job["kms"].get("ca_file")
            kms_ctx = (
                upstream_ctx
                if kms_ca == endpoint.get("ca_file")
                else ssl.create_default_context(cafile=kms_ca)
            )
            dek = await _unwrap(job, sealed, context, kms_ctx)
            try:
                n = envelope.open_into(
                    dek,
                    *(bytes.fromhex(sealed[k]) for k in ("nonce", "ciphertext", "tag")),
                    context,
                    locked.view,
                )
            except (InvalidTag, ValueError):
                raise Failure("credential_unavailable", True) from None
            finally:
                dek[:] = bytes(len(dek))

            async with _client(upstream_ctx, timeout) as client:
                request = client.build_request(
                    "POST",
                    endpoint["url"],
                    content=payload,
                    headers={
                        b"Authorization": b"Bearer " + locked.view[:n],
                        b"Content-Type": b"application/json",
                        b"Accept-Encoding": b"identity",
                    },
                )
                locked.wipe()
                link.send("presend")
                await _control(
                    raw_control, "/data/v1/presend", {"request_id": link.rid, "worker_instance": instance}
                )
                try:
                    resp = await client.send(request, stream=True)
                except (httpx.ConnectError, httpx.ConnectTimeout):
                    raise Failure("connect_failed", True) from None
                finally:
                    request.headers.pop("Authorization", None)
                try:
                    if resp.status_code != 200:
                        raise _status_failure(resp.status_code)
                    link.send("open")
                    await (_read_stream if body["stream"] else _read_json)(resp, link)
                finally:
                    await resp.aclose()


async def _run(conn, job: dict) -> None:
    link = Link(conn, job["request_id"])
    task = asyncio.current_task()
    loop = asyncio.get_running_loop()

    def watch() -> None:
        # 收到取消或父程序消失（EOF）時中止上游連線
        try:
            conn.recv_bytes(64)
        except (EOFError, OSError):
            pass
        try:
            loop.call_soon_threadsafe(task.cancel)
        except RuntimeError:
            pass

    threading.Thread(target=watch, daemon=True).start()
    link.send("ready")
    try:
        await _infer(job, link)
    except Failure as exc:
        link.send("error", code=exc.code, not_sent=exc.not_sent)
    except adapter.AdapterError as exc:
        link.send("error", code=exc.code, not_sent=False)
    except httpx.TimeoutException:
        link.send("error", code="upstream_timeout", not_sent=False)
    except httpx.HTTPError:
        link.send("error", code="upstream_stream_interrupted", not_sent=False)
    except SecureMemoryError:
        link.send("error", code="secure_memory_unavailable", not_sent=True)
    except asyncio.CancelledError:
        link.send("error", code="cancelled", not_sent=False)
    except (UnicodeDecodeError, KeyError, TypeError, ValueError):
        link.send("error", code="upstream_invalid_response", not_sent=False)


def main(conn) -> None:
    try:
        job = strict_json.loads(conn.recv_bytes(channel.MAX_START))
        harden_process(job["secure_memory_required"], die_with_parent=True)
        asyncio.run(_run(conn, job))
    except (EOFError, OSError):
        pass
    except SecureMemoryError:
        Link(conn, job["request_id"]).send("error", code="secure_memory_unavailable", not_sent=True)
    except BaseException:  # noqa: BLE001 - 不得輸出 traceback，其中可能含有敏感內容
        os._exit(70)
    finally:
        conn.close()
    os._exit(0)  # 略過直譯器收尾，盡快結束持有秘密副本的程序
