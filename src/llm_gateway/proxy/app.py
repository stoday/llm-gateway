"""B：只經 Unix socket 接受 A 的請求，重新解析、預留、啟動子程序並輸出外部契約。"""

from __future__ import annotations

import asyncio
import re
import time
from contextlib import asynccontextmanager
from dataclasses import dataclass

import yaml
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse

from ..common import chat, log, strict_json
from ..common.errors import GatewayError
from ..common.money import token_cost
from . import adapter, secure_memory
from .manager import Capacity, Control, Job, Settings, client_error

RID = re.compile(r"^req_[0-9a-f]{32}$")
BINDING = (
    "alias alias_version provider profile_version endpoint_id adapter_type adapter_version model_id price_version"
).split()


@dataclass(frozen=True)
class ProxyConfig:
    endpoints: dict[str, dict]
    kms: dict
    control_url: str
    control_tls: dict
    production: bool
    max_request_bytes: int = 1024 * 1024
    route_ttl_seconds: float = 5


def load_endpoints(path: str, production: bool) -> tuple[dict[str, dict], dict]:
    """受控發布的端點清單：固定 HTTPS 目的地。管理介面與請求都無法變更。"""
    with open(path, encoding="utf-8") as f:
        data = yaml.safe_load(f)
    endpoints = {}
    for eid, e in data["endpoints"].items():
        if set(e) - {"provider", "url", "ca_file"} or not e["url"].startswith("https://"):
            raise ValueError(f"invalid endpoint: {eid}")
        endpoints[eid] = {"id": eid, "provider": e["provider"], "url": e["url"], "ca_file": e.get("ca_file")}
    kms = data["kms"]
    if not kms["base_url"].startswith("https://"):
        raise ValueError("kms must use https")
    if production and kms["base_url"] != "https://cloudkms.googleapis.com":
        raise ValueError("production requires Cloud KMS")
    return endpoints, kms


class Routes:
    """C 的別名映射快照。C 在預留時仍會再次核對版本。"""

    def __init__(self, control: Control, ttl: float):
        self.control, self.ttl = control, ttl
        self._routes: dict[str, dict] = {}
        self._at = -1e9
        self._lock = asyncio.Lock()

    async def get(self, alias: str, force: bool = False) -> dict | None:
        if force or time.monotonic() - self._at > self.ttl:
            async with self._lock:
                if force or time.monotonic() - self._at > self.ttl:
                    data = await self.control.call("GET", "/data/v1/routes")
                    self._routes = {r["alias"]: r for r in data["routes"]}
                    self._at = time.monotonic()
        return self._routes.get(alias)


def bearer(request: Request) -> str:
    scheme, _, key = request.headers.get("authorization", "").partition(" ")
    if scheme.lower() != "bearer" or not key or len(key) > 256:
        raise GatewayError(401, "invalid_api_key", "缺少或無效的憑證。")
    return key


def sse(obj) -> bytes:
    return b"data: " + (obj if isinstance(obj, bytes) else strict_json.canonical(obj)) + b"\n\n"


class Proxy:
    def __init__(self, cfg: ProxyConfig, settings: Settings, control: Control):
        self.cfg, self.settings, self.control = cfg, settings, control
        self.capacity = Capacity(settings)
        self.routes = Routes(control, cfg.route_ttl_seconds)
        self.tasks: set[asyncio.Task] = set()

    def _prepare(self, req: chat.ChatRequest, route: dict) -> tuple[dict, dict, int]:
        endpoint = self.cfg.endpoints.get(route["endpoint_id"])
        if (
            endpoint is None
            or endpoint["provider"] != route["provider"]
            or (route["adapter_type"], route["adapter_version"])
            != (adapter.ADAPTER_TYPE, adapter.ADAPTER_VERSION)
        ):
            log.event("credential-proxy", "route_not_ready", alias=route["alias"])
            raise GatewayError(503, "route_not_ready", "此模型路由尚未就緒。")
        max_output = req.max_output or route["default_max_output"]
        if max_output > route["max_output"]:
            raise GatewayError(
                400, "max_tokens_exceeded", f"輸出上限不得超過 {route['max_output']}。", "max_tokens"
            )
        try:
            body = adapter.build_request(
                route["capabilities"],
                route["model_id"],
                req.message_dicts(),
                max_output,
                req.stream,
                req.temperature,
            )
        except adapter.UnsupportedFeature as exc:
            raise GatewayError(400, exc.code, "此模型不支援指定的功能。", exc.param) from None
        except adapter.AdapterError as exc:
            raise GatewayError(503, exc.code, "此模型路由尚未就緒。") from None
        return endpoint, body, max_output

    async def _authorize(self, req, request_id, key, idem):
        for attempt in (0, 1):
            route = await self.routes.get(req.model, force=attempt == 1)
            base = {"request_id": request_id, "virtual_key": key, "idempotency_key": idem, "alias": req.model}
            if route is None:
                # 由 C 判定憑證與權限，未知別名一律不放行
                await self.control.call("POST", "/data/v1/authorize", base)
                raise GatewayError(503, "route_version_mismatch", "模型路由已更新，請重新送出請求。")
            endpoint, body, max_output = self._prepare(req, route)
            tokens = req.input_token_upper_bound
            cost = token_cost(tokens, route["input_microusd_per_m"]) + token_cost(
                max_output + route["reasoning_token_bound"], route["output_microusd_per_m"]
            )
            binding = {k: route[k] for k in BINDING if k in route} | {"alias_version": route["version"]}
            try:
                grant = await self.control.call(
                    "POST",
                    "/data/v1/authorize",
                    base
                    | binding
                    | {
                        "fingerprint": adapter.fingerprint(endpoint["id"], body),
                        "input_token_bound": tokens,
                        "max_output": max_output,
                        "cost_bound_microusd": cost,
                    },
                )
                return grant, endpoint, body, binding | {"max_output": max_output}
            except GatewayError as exc:
                if exc.code != "route_version_mismatch" or attempt:
                    raise
        raise AssertionError("unreachable")

    async def submit(self, raw: bytes, request_id: str, key: str, idem: str | None):
        req = chat.parse(raw, self.cfg.max_request_bytes)
        await self.capacity.acquire()  # 先取得容量再預留
        try:
            grant, endpoint, body, binding = await self._authorize(req, request_id, key, idem)
        except BaseException:
            self.capacity.release()
            raise
        job = Job(
            request_id,
            {
                "request_id": request_id,
                "ticket": grant["ticket"],
                "binding": binding,
                "endpoint": endpoint,
                "body": body,
                "kms": self.cfg.kms,
                "control": {"url": self.cfg.control_url, "tls": self.cfg.control_tls},
                "read_timeout": self.settings.idle_seconds,
                "secure_memory_required": self.settings.secure_memory_required,
            },
            grant["total_timeout_seconds"],
            self.control,
            self.settings,
        )

        async def run():
            try:
                await job.run()
            finally:
                self.capacity.release()

        task = asyncio.create_task(run())
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)
        return req, job

    async def respond(self, req: chat.ChatRequest, job: Job, request: Request) -> Response:
        meta = {
            "id": f"chatcmpl-{job.request_id[4:]}",
            "created": int(time.time()),
            "model": req.model,
        }
        events = job.stream()
        first = await self._until_disconnect(anext(events), job, request)
        if first["t"] == "error":
            raise client_error(first["code"])
        if req.stream:
            return StreamingResponse(
                self._sse(req, job, events, meta),
                media_type="text/event-stream",
                headers={"cache-control": "no-store"},
            )
        text = []
        async for ev in events:
            if ev["t"] == "delta":
                text.append(ev["text"])
            elif ev["t"] == "error":
                raise client_error(ev["code"])
            else:
                out = meta | {
                    "object": "chat.completion",
                    "choices": [
                        {
                            "index": 0,
                            "message": {"role": "assistant", "content": "".join(text)},
                            "finish_reason": ev["finish"],
                        }
                    ],
                }
                if ev["usage"]:
                    out["usage"] = public_usage(ev["usage"])
                return Response(strict_json.canonical(out), media_type="application/json")
        raise client_error("worker_failed")

    @staticmethod
    async def _until_disconnect(coro, job: Job, request: Request) -> dict:
        async def gone():
            while (await request.receive())["type"] != "http.disconnect":
                pass

        main, watch = asyncio.ensure_future(coro), asyncio.create_task(gone())
        try:
            await asyncio.wait({main, watch}, return_when=asyncio.FIRST_COMPLETED)
            if not main.done():
                job.cancel("client_disconnected")
            return await main
        except asyncio.CancelledError:
            job.cancel("client_disconnected")
            raise
        finally:
            watch.cancel()

    async def _sse(self, req, job: Job, events, meta):
        def chunk(choices, usage=None):
            out = meta | {"object": "chat.completion.chunk", "choices": choices}
            if req.include_usage:
                out["usage"] = usage
            return sse(out)

        done = False
        role = {"role": "assistant"}
        try:
            async for ev in events:
                if ev["t"] == "delta":
                    yield chunk(
                        [{"index": 0, "delta": role | {"content": ev["text"]}, "finish_reason": None}]
                    )
                    role = {}
                elif ev["t"] == "error":
                    done = True
                    yield sse(client_error(ev["code"]).body())
                elif ev["t"] == "final":
                    done = True
                    yield chunk([{"index": 0, "delta": role, "finish_reason": ev["finish"]}])
                    if req.include_usage and ev["usage"]:
                        yield chunk([], public_usage(ev["usage"]))
                    yield sse(b"[DONE]")
        finally:
            if not done:
                job.cancel("client_disconnected")


def public_usage(u: dict) -> dict:
    return {k: u[k] for k in ("prompt_tokens", "completion_tokens", "total_tokens")}


def create_app(cfg: ProxyConfig, settings: Settings, control: Control) -> FastAPI:
    @asynccontextmanager
    async def lifespan(app: FastAPI):
        # 自檢失敗即拋出，服務不會就緒
        secure_memory.harden_process(settings.secure_memory_required)
        secure_memory.self_check(settings.secure_memory_required)
        app.state.proxy = Proxy(cfg, settings, control)
        yield
        if app.state.proxy.tasks:
            await asyncio.wait(app.state.proxy.tasks, timeout=10)

    app = FastAPI(title="LLM Gateway 憑證代理", docs_url=None, redoc_url=None, lifespan=lifespan)

    @app.exception_handler(GatewayError)
    async def _err(_: Request, exc: GatewayError):
        return JSONResponse(exc.body(), exc.status)

    def proxy() -> Proxy:
        return app.state.proxy

    @app.get("/health")
    async def health():
        await control.call("GET", "/data/v1/health")
        return {"ok": True, "active": proxy().capacity.active, "waiting": proxy().capacity.waiting}

    @app.get("/v1/models")
    async def models(request: Request):
        return await control.call("POST", "/data/v1/models", {"virtual_key": bearer(request)})

    @app.get("/v1/requests/{request_id}")
    async def status(request_id: str, request: Request):
        return await control.call(
            "POST",
            "/data/v1/request-status",
            {"virtual_key": bearer(request), "request_id": request_id[:64]},
        )

    @app.post("/v1/chat/completions")
    async def completions(request: Request):
        request_id = request.headers.get("x-request-id", "")
        if not RID.match(request_id):
            raise GatewayError(400, "invalid_request", "缺少請求 ID。")
        key = bearer(request)
        raw = bytearray()
        async for part in request.stream():
            raw += part
            if len(raw) > cfg.max_request_bytes:
                raise GatewayError(413, "request_too_large", "請求內容超過大小上限。")
        req, job = await proxy().submit(bytes(raw), request_id, key, request.headers.get("idempotency-key"))
        return await proxy().respond(req, job, request)

    return app
