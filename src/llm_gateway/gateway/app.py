"""A：公開入口。檢查格式、大小與初步限流，經 Unix socket 轉給 B。無解密、帳本或上游權限。"""

from __future__ import annotations

import hashlib
import time
import uuid
from collections import OrderedDict

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse
from starlette.background import BackgroundTask
from starlette.exceptions import HTTPException

from ..common import chat, log
from ..common.errors import GatewayError
from ..common.strict_json import canonical

FORBIDDEN_HEADER_PREFIXES = ("x-goog-", "x-upstream-", "x-api-key", "api-key", "x-base-url")


class RateLimiter:
    """入口的粗略限流，只用來降低 C 的負擔；正式額度由 C 判定。"""

    def __init__(self, per_minute: int, max_keys: int = 10_000):
        self.per_minute, self.max_keys = per_minute, max_keys
        self._hits: OrderedDict[str, tuple[int, int]] = OrderedDict()

    def allow(self, key: str) -> bool:
        minute = int(time.monotonic() // 60)
        start, n = self._hits.pop(key, (minute, 0))
        n = n + 1 if start == minute else 1
        self._hits[key] = (minute, n)
        if len(self._hits) > self.max_keys:
            self._hits.popitem(last=False)
        return n <= self.per_minute


def create_app(proxy: httpx.AsyncClient, max_bytes: int = 1024 * 1024, per_minute: int = 600) -> FastAPI:
    app = FastAPI(title="LLM Gateway", version="1", docs_url=None, redoc_url=None, openapi_url=None)
    limiter = RateLimiter(per_minute)

    @app.middleware("http")
    async def request_id(request: Request, call_next):
        request.state.rid = f"req_{uuid.uuid4().hex}"
        response = await call_next(request)
        response.headers["x-request-id"] = request.state.rid
        response.headers["cache-control"] = "no-store"
        return response

    @app.exception_handler(GatewayError)
    async def _err(request: Request, exc: GatewayError):
        log.event(
            "gateway", "request_rejected", request_id=request.state.rid, code=exc.code, status=exc.status
        )
        return JSONResponse(exc.body(), exc.status)

    @app.exception_handler(HTTPException)
    async def _http(_: Request, exc: HTTPException):
        return JSONResponse(
            GatewayError(exc.status_code, "not_found", "不支援此端點。").body(), exc.status_code
        )

    def precheck(request: Request) -> dict[str, str]:
        auth = request.headers.get("authorization", "")
        if not auth.lower().startswith("bearer ") or len(auth) > 300:
            raise GatewayError(401, "invalid_api_key", "缺少或無效的憑證。")
        for name in request.headers:
            if name.startswith(FORBIDDEN_HEADER_PREFIXES):
                raise GatewayError(400, "unsupported_header", "不支援指定上游標頭。", name[:64])
        if request.url.query:
            raise GatewayError(400, "unsupported_parameter", "不支援查詢參數。")
        client = request.client.host if request.client else "unknown"
        if not limiter.allow(hashlib.sha256(auth.encode()).hexdigest()) or not limiter.allow(f"ip:{client}"):
            raise GatewayError(429, "gateway_rate_limited", "請求過於頻繁，請稍後再試。")
        return {"authorization": auth, "x-request-id": request.state.rid}

    async def send(request: httpx.Request) -> httpx.Response:
        try:
            return await proxy.send(request, stream=True)
        except httpx.HTTPError as exc:
            log.event("gateway", "proxy_unreachable", error=type(exc).__name__)
            if request.method == "POST" and not isinstance(exc, httpx.ConnectError | httpx.ConnectTimeout):
                # 內容已交給 B，上游可能已計費，不可暗示能安全重送
                raise GatewayError(502, "proxy_interrupted", "代理中斷，請依請求 ID 查詢狀態。") from None
            raise GatewayError(503, "proxy_unavailable", "代理服務暫時不可用。") from None

    async def fetch(path: str, headers: dict) -> tuple[int, dict]:
        r = await send(proxy.build_request("GET", path, headers=headers))
        try:
            await r.aread()
            return r.status_code, r.json()
        except (httpx.HTTPError, ValueError):
            raise GatewayError(503, "proxy_unavailable", "代理服務暫時不可用。") from None
        finally:
            await r.aclose()

    @app.get("/healthz")
    async def healthz():
        status, _ = await fetch("/health", {})
        return JSONResponse({"ok": status == 200}, 200 if status == 200 else 503)

    @app.get("/v1/models")
    async def models(request: Request):
        status, data = await fetch("/v1/models", precheck(request))
        if status != 200:
            return JSONResponse(data, status)
        items = [
            {"id": m["id"], "object": "model", "created": m["created"], "owned_by": "gateway"}
            for m in data["models"]
        ]
        return {"object": "list", "data": items}

    @app.get("/v1/requests/{request_id}")
    async def status(request_id: str, request: Request):
        if not request_id.replace("_", "").isalnum():
            raise GatewayError(404, "request_not_found", "查無此請求。")
        code, data = await fetch(f"/v1/requests/{request_id[:64]}", precheck(request))
        return JSONResponse(data, code)

    @app.post("/v1/chat/completions")
    async def completions(request: Request):
        headers = precheck(request)
        idem = request.headers.get("idempotency-key")
        if idem is not None:
            if not 0 < len(idem) <= 255:
                raise GatewayError(400, "invalid_request", "冪等鍵長度錯誤。", "Idempotency-Key")
            headers["idempotency-key"] = idem
        raw = bytearray()
        async for part in request.stream():
            raw += part
            if len(raw) > max_bytes:
                raise GatewayError(413, "request_too_large", "請求內容超過大小上限。")
        parsed = chat.parse(bytes(raw), max_bytes)
        upstream = proxy.build_request(
            "POST",
            "/v1/chat/completions",
            content=bytes(raw),
            headers=headers | {"content-type": "application/json"},
        )
        r = await _abort_on_disconnect(request, send(upstream))
        if parsed.stream and r.status_code == 200:
            return StreamingResponse(
                relay(r), media_type="text/event-stream", background=BackgroundTask(r.aclose)
            )
        try:
            body = await _abort_on_disconnect(request, r.aread())
        except httpx.HTTPError:
            raise GatewayError(502, "proxy_interrupted", "代理中斷，請依請求 ID 查詢狀態。") from None
        finally:
            await r.aclose()
        return Response(body, r.status_code, media_type="application/json")

    return app


async def relay(r: httpx.Response):
    """逐段轉送。B 中斷且沒有終止標記時補上錯誤事件，不偽造成功。"""
    tail = b""
    try:
        async for part in r.aiter_raw():
            tail = (tail + part)[-4096:]
            yield part
        complete = tail.endswith(b"data: [DONE]\n\n") or b'data: {"error":' in tail
    except httpx.HTTPError:
        complete = False
    finally:
        await r.aclose()
    if not complete:
        err = GatewayError(502, "proxy_interrupted", "代理中斷，請依請求 ID 查詢狀態。")
        yield b"data: " + canonical(err.body()) + b"\n\n"


async def _abort_on_disconnect(request: Request, coro):
    import asyncio

    async def gone():
        while (await request.receive())["type"] != "http.disconnect":
            pass

    main, watch = asyncio.ensure_future(coro), asyncio.create_task(gone())
    try:
        await asyncio.wait({main, watch}, return_when=asyncio.FIRST_COMPLETED)
        if not main.done():
            raise GatewayError(499, "client_disconnected", "用戶端已中斷連線。")
        return main.result()
    finally:
        for t in (main, watch):
            t.cancel()
        await asyncio.gather(main, watch, return_exceptions=True)
