"""開發與測試用的假上游。以合成憑證模擬各外部服務的 HTTP 契約，絕不可用於正式環境。

訊息內容中的 [[指令]] 控制模型端點行為，例如 [[429]]、[[slow]]、[[drop]]、[[nousage]]。
"""

from __future__ import annotations

import asyncio
import base64
import json
import os
import re
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import uvicorn
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, StreamingResponse

from ..common.server import config

PROVIDERS = {
    "gemini": {"limit": "max_tokens", "eol": "\n"},
    "acme": {"limit": "max_completion_tokens", "eol": "\r\n"},
}


class State:
    def __init__(self, keys: dict[str, dict[str, str]], master: bytes, latency: float):
        # keys: provider -> {明文金鑰: API Keys 資源名稱}
        self.keys = keys
        self.aes = AESGCM(master)
        self.latency = latency
        self.calls: list[dict] = []
        self.external: list[float] = []
        self.deleted: dict[str, str] = {}
        self.toggles: dict = {}
        self.counts = {"kms": 0, "monitoring": 0, "bigquery": 0, "bigquery_dry": 0, "delete": 0}
        self.billing: list[dict] = []


def create_app(st: State) -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None)

    @app.get("/token")
    async def token(request: Request):
        if request.headers.get("metadata-flavor") != "Google":
            return JSONResponse({}, 403)
        return {"access_token": "fake-short-lived-token", "expires_in": 300, "token_type": "Bearer"}

    def authorized(request: Request) -> bool:
        return request.headers.get("authorization") == "Bearer fake-short-lived-token"

    # ---- Cloud KMS ----
    @app.post("/kms/v1/{name:path}")
    async def kms(name: str, request: Request):
        if st.toggles.get("kms_down"):
            return JSONResponse({"error": {}}, 503)
        if not authorized(request):
            return JSONResponse({"error": {}}, 403)
        key, _, op = name.rpartition(":")
        body = await request.json()
        aad = base64.b64decode(body.get("additionalAuthenticatedData", "")) + key.encode()
        if op == "encrypt":
            nonce = os.urandom(12)
            sealed = nonce + st.aes.encrypt(nonce, base64.b64decode(body["plaintext"]), aad)
            return {"name": key, "ciphertext": base64.b64encode(sealed).decode()}
        st.counts["kms"] += 1
        raw = base64.b64decode(body["ciphertext"])
        try:
            return {"plaintext": base64.b64encode(st.aes.decrypt(raw[:12], raw[12:], aad)).decode()}
        except InvalidTag:
            return JSONResponse({"error": {}}, 400)

    # ---- 模型 ----
    def register(provider: str, path: str):
        @app.post(path)
        async def chat(request: Request):
            body = await request.json()
            auth = request.headers.get("authorization", "")
            name = st.keys[provider].get(auth.removeprefix("Bearer "))
            valid = name is not None and name not in st.deleted
            st.calls.append(
                {
                    "provider": provider,
                    "at": time.time(),
                    "body": body,
                    "authorized": valid,
                    "key": name,
                    "headers": sorted(request.headers.keys()),
                    "disconnected": False,
                }
            )
            call = st.calls[-1]
            if not valid:
                return JSONResponse({"error": {"message": "bad key"}}, 401)
            spec = PROVIDERS[provider]
            other = {"max_tokens", "max_completion_tokens"} - {spec["limit"]}
            if spec["limit"] not in body or other & set(body):
                return JSONResponse({"error": {"message": "limit field"}}, 400)
            return await respond(provider, body, call, request)

    async def respond(provider, body, call, request):
        text_in = "".join(m["content"] for m in body["messages"])
        cmds = set(re.findall(r"\[\[(\w+)\]\]", text_in))
        await asyncio.sleep(st.latency)
        for code in (429, 500, 503):
            if str(code) in cmds:
                return JSONResponse({"error": {"message": "secret upstream detail"}}, code)
        if "redirect" in cmds:
            return JSONResponse({}, 307, headers={"location": "https://127.0.0.1:1/steal"})
        if "hang" in cmds:
            await asyncio.sleep(300)
        limit = body[PROVIDERS[provider]["limit"]]
        reply = "" if "empty" in cmds else f"您好，這是{provider}的合成回應。"
        words = [reply[i : i + 3] for i in range(0, len(reply), 3)]
        if "long" in cmds:
            words = ["資料" * 20] * 200
        prompt, output = max(1, len(text_in) // 2), max(1, len(words))
        finish = "stop"
        if "long" not in cmds and output > limit and "overrun" not in cmds:
            words, output, finish = words[:limit], limit, "length"
        if "filter" in cmds:
            finish = "content_filter"
        if "tool" in cmds:
            finish = "tool_calls"
        if "overrun" in cmds:
            output = limit * 50
        thinking = 7 if "think" in cmds else 0
        usage = {
            "prompt_tokens": prompt,
            "completion_tokens": output,
            "total_tokens": prompt + output + thinking,
        }
        base = {"id": "upstream-internal-id", "created": 1, "model": body["model"]}
        if not body["stream"]:
            if "slow" in cmds:
                await asyncio.sleep(8)
            out = base | {
                "object": "chat.completion",
                "choices": [
                    {
                        "index": 0,
                        "message": {"role": "assistant", "content": "".join(words)},
                        "finish_reason": finish,
                    }
                ],
            }
            if "nousage" not in cmds:
                out["usage"] = usage
            return JSONResponse(out)

        eol = PROVIDERS[provider]["eol"]

        def ev(obj):
            data = obj if isinstance(obj, str) else json.dumps(obj, ensure_ascii=False)
            return f"data: {data}{eol}{eol}".encode()

        async def events():
            try:
                if provider == "acme":
                    first = {"index": 0, "delta": {"role": "assistant", "content": ""}, "finish_reason": None}
                    yield ev(base | {"choices": [first]})
                for i, w in enumerate(words):
                    if "drop" in cmds and i == 2:
                        return
                    if "slow" in cmds:
                        await asyncio.sleep(1)
                    elif "long" in cmds:
                        await asyncio.sleep(0.1)
                    yield ev(
                        base | {"choices": [{"index": 0, "delta": {"content": w}, "finish_reason": None}]}
                    )
                yield ev(base | {"choices": [{"index": 0, "delta": {}, "finish_reason": finish}]})
                if "nousage" not in cmds and body.get("stream_options", {}).get("include_usage"):
                    yield ev(base | {"choices": [], "usage": usage})
                yield ev("[DONE]")
            except asyncio.CancelledError:
                call["disconnected"] = True
                raise

        return StreamingResponse(events(), media_type="text/event-stream")

    register("gemini", "/gemini/v1beta/openai/chat/completions")
    register("acme", "/acme/v1/chat/completions")

    # ---- Cloud Monitoring ----
    @app.get("/monitoring/v3/projects/{project}/timeSeries")
    async def series(project: str, request: Request):
        st.counts["monitoring"] += 1
        if st.toggles.get("monitoring_down"):
            return JSONResponse({"error": {}}, 503)
        if not authorized(request):
            return JSONResponse({"error": {}}, 403)
        if st.toggles.get("monitoring_empty"):
            return {}
        start = datetime.fromisoformat(request.query_params["interval.startTime"]).timestamp()
        end = datetime.fromisoformat(request.query_params["interval.endTime"]).timestamp()
        stamps = [c["at"] for c in st.calls if c["provider"] == "gemini" and c["authorized"]] + st.external
        buckets: dict[int, int] = {}
        for t in stamps:
            if start <= t < end:
                buckets[int(t // 60)] = buckets.get(int(t // 60), 0) + 1

        def iso(m):
            return datetime.fromtimestamp(m * 60, UTC).isoformat().replace("+00:00", "Z")

        points = [
            {"interval": {"startTime": iso(m), "endTime": iso(m + 1)}, "value": {"int64Value": str(n)}}
            for m, n in sorted(buckets.items(), reverse=True)
        ]
        labels = {"service": "generativelanguage.googleapis.com"}
        out = {"timeSeries": []}
        if points:
            out["timeSeries"].append(
                {
                    "metric": {"labels": {"response_code": "200"}},
                    "resource": {
                        "type": "consumed_api",
                        "labels": labels | {"method": "fake.ChatCompletions"},
                    },
                    "points": points,
                }
            )
        out["timeSeries"].append(
            {
                "metric": {"labels": {}},
                "resource": {"type": "consumed_api", "labels": labels | {"method": "fake.ListModels"}},
                "points": points[:1],
            }
        )
        if st.toggles.get("monitoring_paged"):
            out["nextPageToken"] = "more"
        return out

    @app.get("/monitoring/v3/projects/{project}/metricDescriptors/{name:path}")
    async def descriptor(project: str, name: str, request: Request):
        if st.toggles.get("monitoring_down"):
            return JSONResponse({"error": {}}, 503)
        if not authorized(request):
            return JSONResponse({"error": {}}, 403)
        return {"type": name}

    # ---- BigQuery ----
    @app.post("/bigquery/v2/projects/{project}/queries")
    async def bigquery(project: str, request: Request):
        body = await request.json()
        if st.toggles.get("bigquery_down"):
            return JSONResponse({"error": {}}, 503)
        if not authorized(request):
            return JSONResponse({"error": {}}, 403)
        size = int(st.toggles.get("bigquery_bytes", 5 << 20))
        if body.get("dryRun"):
            st.counts["bigquery_dry"] += 1
            return {"totalBytesProcessed": str(size), "jobComplete": True}
        st.counts["bigquery"] += 1
        if "service_name" in body["query"]:
            cols = "service_id service_name sku_id sku_name currency cost exported".split()
            items = [
                (r["service_id"], "Gemini API", r["sku_id"], "Tokens", r["currency"], r["cost"], "2026-12-31")
                for r in st.billing
            ]
            return {
                "jobComplete": True,
                "schema": {"fields": [{"name": c} for c in cols]},
                "rows": [{"f": [{"v": str(v)} for v in i]} for i in items],
                "totalBytesProcessed": str(size),
            }
        names = "window_start project_id service_id sku_id currency cost credits export_time".split()
        return {
            "jobComplete": True,
            "schema": {"fields": [{"name": n} for n in names]},
            "rows": [{"f": [{"v": str(r[n])} for n in names]} for r in st.billing],
            "totalBytesProcessed": str(size),
            "totalBytesBilled": str(max(size, 10 << 20)),
        }

    # ---- API Keys ----
    @app.api_route("/apikeys/v2/{name:path}", methods=["GET", "DELETE"])
    async def apikeys(name: str, request: Request):
        if not authorized(request):
            return JSONResponse({"error": {}}, 403)
        if st.toggles.get("apikeys_denied"):
            return JSONResponse({"error": {}}, 403)
        if request.method == "DELETE":
            st.counts["delete"] += 1
            if not st.toggles.get("apikeys_stuck"):
                st.deleted[name] = datetime.now(UTC).isoformat()
            if st.toggles.get("apikeys_timeout"):
                return JSONResponse({"error": {}}, 504)
            return {"name": f"operations/{len(st.deleted)}", "done": False}
        return {"name": name} | ({"deleteTime": st.deleted[name]} if name in st.deleted else {})

    # ---- 測試控制 ----
    @app.get("/_test/state")
    async def state():
        return {"calls": st.calls, "counts": st.counts, "deleted": st.deleted, "toggles": st.toggles}

    @app.post("/_test/set")
    async def set_(request: Request):
        body = await request.json()
        st.toggles.update(body.get("toggles", {}))
        for offset in body.get("external_minutes_ago", []):
            minute = datetime.now(UTC).replace(second=0, microsecond=0) - timedelta(minutes=offset)
            st.external.append(minute.timestamp() + 30)
        if "billing" in body:
            st.billing = body["billing"]
        if body.get("reset_external"):
            st.external.clear()
        return {"ok": True}

    return app


def main() -> None:
    cfg = json.loads(Path(os.environ["FAKES_CONFIG"]).read_text(encoding="utf-8"))
    st = State(cfg["keys"], bytes.fromhex(cfg["kms_master"]), float(os.environ.get("FAKES_LATENCY", "0.02")))
    conf = config(create_app(st), port=int(os.environ["PORT"]), tls=(cfg["cert"], cfg["key"]))
    asyncio.run(uvicorn.Server(conf).serve())


if __name__ == "__main__":
    main()
