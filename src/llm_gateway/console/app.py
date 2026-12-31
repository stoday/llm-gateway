"""F：內網管理介面。只轉呼叫 C 的管理 API，不持有資料庫、Google 或 KMS 權限，也不自行判定角色。"""

from __future__ import annotations

import base64
import hashlib
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from decimal import Decimal, InvalidOperation
from pathlib import Path
from urllib.parse import urlencode
from zoneinfo import ZoneInfo

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from ..common import log
from ..common.errors import GatewayError
from ..common.money import MICRO, usd
from . import labels

COOKIE = "__Host-llmgw"
OIDC_COOKIE = "__Host-llmgw-oidc"
HERE = Path(__file__).parent
SECURITY_HEADERS = {
    "content-security-policy": "default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self';"
    " connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
    "cross-origin-opener-policy": "same-origin",
    "strict-transport-security": "max-age=31536000",
}
PAGES = [
    ("/", "總覽"),
    ("/projects", "專案與模型"),
    ("/keys", "虛擬金鑰"),
    ("/costs", "費用與對帳"),
    ("/incidents", "事件與止損"),
    ("/system", "政策與系統"),
    ("/reviews", "覆核與稽核"),
]


@dataclass(frozen=True)
class OidcConfig:
    authorize_url: str
    token_url: str
    client_id: str
    client_secret: str
    redirect_url: str
    ca_file: str | None = None


class LoginRequired(Exception):
    pass


def local_time(value: str | None, fmt: str = "%Y-%m-%d %H:%M:%S") -> str:
    if not value:
        return "無資料"
    return datetime.fromisoformat(value).astimezone(ZoneInfo("Asia/Taipei")).strftime(fmt)


def money_input(value: int | None) -> str:
    return "" if value is None else format(Decimal(value) / MICRO, "f")


def to_micro(text: str, field: str) -> int | None:
    """空白代表不另設較低額度；不接受科學記號以外的非數值。"""
    if not text.strip():
        return None
    try:
        amount = Decimal(text.strip().replace(",", ""))
        if not amount.is_finite() or amount < 0 or amount > 10**9:
            raise InvalidOperation
        return int(amount * MICRO)
    except InvalidOperation:
        raise GatewayError(400, "invalid_value", "請輸入有效金額。", field) from None


def to_int(text: str, field: str) -> int | None:
    if not text.strip():
        return None
    if not text.strip().isascii() or not text.strip().isdigit() or len(text) > 9:
        raise GatewayError(400, "invalid_value", "請輸入非負整數。", field)
    return int(text)


def trend_bars(trend: list[dict], hours: int, as_of: str) -> dict:
    """補齊沒有請求的小時。本地帳本完整，因此缺列就是零，而非未知。"""
    end = datetime.fromisoformat(as_of).astimezone(UTC).replace(minute=0, second=0, microsecond=0)
    data = {datetime.fromisoformat(t["hour"]).astimezone(UTC): t for t in trend}
    slots = [end - timedelta(hours=i) for i in range(hours - 1, -1, -1)]
    top = max([t["amount"] for t in trend], default=0)
    width, height, step = 720, 140, 720 / max(1, len(slots))
    bars = []
    for i, s in enumerate(slots):
        t = data.get(s, {"amount": 0, "requests": 0})
        h = round(t["amount"] / top * height, 1) if top else 0
        w = round(min(step - 2, 24), 2)
        x = round(i * step + (step - w) / 2, 2)
        r = min(4, h, w / 2)
        path = (
            f"M{x},{height} v{-(h - r):.1f} q0,{-r} {r},{-r} h{w - 2 * r:.2f} q{r},0 {r},{r} v{h - r:.1f} z"
            if h
            else ""
        )
        bars.append(
            {
                "x": round(i * step, 2),
                "w": round(step, 2),
                "path": path,
                "label": local_time(s.isoformat(), "%m/%d %H:00"),
                "amount": t["amount"],
                "requests": t["requests"],
                "tick": local_time(s.isoformat(), "%H:00") if i % max(1, hours // 6) == 0 else None,
            }
        )
    return {"bars": bars, "top": top, "width": width, "height": height}


def create_app(
    control: httpx.AsyncClient, public_url: str, local: bool, oidc: OidcConfig | None = None
) -> FastAPI:
    app = FastAPI(title="LLM Gateway 管理介面", docs_url=None, redoc_url=None, openapi_url=None)
    app.mount("/static", StaticFiles(directory=HERE / "static"))
    templates = Jinja2Templates(directory=HERE / "templates")
    env = templates.env
    env.filters |= {"usd": usd, "time": local_time, "money_input": money_input}
    env.filters |= {name: getattr(labels, name) for name in labels.FILTERS}
    env.globals |= {"pages": PAGES, "public_url": public_url, "new_idem": lambda: secrets.token_hex(12)}

    @app.middleware("http")
    async def harden(request: Request, call_next):
        site = request.headers.get("sec-fetch-site", "same-origin")
        if request.method == "POST" and site not in ("same-origin", "none"):
            # CSRF 權杖之外的第二道檢查：瀏覽器標示為跨站的寫入一律拒絕
            response = Response("跨站請求已拒絕。", 403, media_type="text/plain; charset=utf-8")
        else:
            response = await call_next(request)
        for k, v in SECURITY_HEADERS.items():
            response.headers[k] = v
        if not request.url.path.startswith("/static/"):
            response.headers["cache-control"] = "no-store"
        return response

    async def api(request: Request, method: str, path: str, body=None, params=None, csrf="") -> dict:
        headers = {}
        token = request.cookies.get(COOKIE)
        if token:
            headers["authorization"] = f"Bearer {token}"
        if csrf:
            headers["x-csrf-token"] = csrf
        if request.headers.get("x-background-refresh"):
            headers["x-background-refresh"] = "1"
        try:
            r = await control.request(
                method,
                path,
                json=body,
                params={k: v for k, v in (params or {}).items() if v},
                headers=headers,
            )
            data = r.json()
        except (httpx.HTTPError, ValueError) as exc:
            log.event("console", "control_unreachable", error=type(exc).__name__)
            if method == "GET":
                raise GatewayError(503, "control_unavailable", "無法取得資料，目前狀態未知。") from None
            raise GatewayError(
                504,
                "result_unknown",
                "結果待確認。請先到「事件與止損」或「覆核與稽核」查詢，再決定是否重送。",
            ) from None
        if r.status_code == 401 and path != "/admin/v1/session":
            raise LoginRequired
        if r.status_code != 200:
            raise GatewayError.from_body(r.status_code, data)
        return data

    async def me(request: Request) -> dict:
        if not request.cookies.get(COOKIE):
            raise LoginRequired
        try:
            return await api(request, "GET", "/admin/v1/session")
        except GatewayError as exc:
            if exc.status == 401:
                raise LoginRequired from None
            raise

    async def page(request: Request, name: str, status: int = 200, **ctx) -> Response:
        user = ctx.pop("user", None) or await me(request)
        ok = labels.NOTICES.get(request.query_params.get("ok", ""))
        ctx = {"user": user, "ok": ok, "error": None, "path": request.url.path} | ctx
        return templates.TemplateResponse(request, name, ctx, status_code=status)

    @app.exception_handler(LoginRequired)
    async def _login(request: Request, _):
        if request.headers.get("x-background-refresh"):
            return Response(status_code=401)
        r = RedirectResponse("/login", 303)
        r.delete_cookie(COOKIE, path="/", secure=True, httponly=True, samesite="strict")
        return r

    @app.exception_handler(GatewayError)
    async def _err(request: Request, exc: GatewayError):
        if request.headers.get("x-background-refresh"):
            return Response(status_code=503)
        try:
            user = await me(request)
        except (LoginRequired, GatewayError):
            user = None
        return templates.TemplateResponse(
            request, "error.html", {"user": user, "exc": exc, "path": ""}, status_code=exc.status
        )

    def done(path: str, code: str) -> RedirectResponse:
        return RedirectResponse(f"{path}?ok={code}", 303)

    # ---- 登入 ----
    def set_session(token: str) -> RedirectResponse:
        r = RedirectResponse("/", 303)
        r.set_cookie(COOKIE, token, path="/", secure=True, httponly=True, samesite="strict")
        return r

    def login_page(request: Request, error=None, status=200):
        return templates.TemplateResponse(
            request,
            "login.html",
            {"local": local, "oidc": oidc is not None, "error": error},
            status_code=status,
        )

    @app.get("/login")
    async def login(request: Request):
        return login_page(request)

    @app.post("/login")
    async def login_submit(request: Request):
        f = await request.form()
        body = {k: str(f.get(k, "")) for k in ("username", "password", "totp")}
        try:
            return set_session((await api(request, "POST", "/admin/v1/session", body))["token"])
        except GatewayError as exc:
            return login_page(request, exc.message, exc.status)

    @app.get("/login/sso")
    async def sso(request: Request):
        if oidc is None:
            raise GatewayError(404, "not_found", "未設定企業 SSO。")
        state, nonce, verifier = (secrets.token_urlsafe(32) for _ in range(3))
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        query = urlencode(
            {
                "response_type": "code",
                "client_id": oidc.client_id,
                "redirect_uri": oidc.redirect_url,
                "scope": "openid",
                "state": state,
                "nonce": nonce,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "prompt": "login",
            }
        )
        r = RedirectResponse(f"{oidc.authorize_url}?{query}", 303)
        # 由外部網站導回時須能帶上 Cookie，因此使用 Lax；十分鐘後失效
        r.set_cookie(
            OIDC_COOKIE,
            f"{state}.{nonce}.{verifier}",
            max_age=600,
            path="/",
            secure=True,
            httponly=True,
            samesite="lax",
        )
        return r

    @app.get("/login/callback")
    async def callback(request: Request, code: str = "", state: str = ""):
        parts = request.cookies.get(OIDC_COOKIE, "").split(".")
        if oidc is None or len(parts) != 3 or not secrets.compare_digest(parts[0], state):
            return login_page(request, "SSO 驗證失敗，請重新登入。", 401)
        try:
            async with httpx.AsyncClient(verify=oidc.ca_file or True, timeout=10, trust_env=False) as c:
                r = await c.post(
                    oidc.token_url,
                    data={
                        "grant_type": "authorization_code",
                        "code": code,
                        "redirect_uri": oidc.redirect_url,
                        "client_id": oidc.client_id,
                        "client_secret": oidc.client_secret,
                        "code_verifier": parts[2],
                    },
                )
                r.raise_for_status()
                id_token = r.json()["id_token"]
            body = {"id_token": id_token, "nonce": parts[1]}
            response = set_session((await api(request, "POST", "/admin/v1/session/oidc", body))["token"])
        except (httpx.HTTPError, KeyError, ValueError):
            return login_page(request, "SSO 暫時無法使用。", 502)
        except GatewayError as exc:
            return login_page(request, exc.message, exc.status)
        response.delete_cookie(OIDC_COOKIE, path="/", secure=True, httponly=True, samesite="lax")
        # Strict Cookie 不會隨外部導回的重新導向送出，因此先落在同站頁面再前往首頁
        response.headers["location"] = "/login/complete"
        return response

    @app.get("/login/complete")
    async def complete(request: Request):
        return templates.TemplateResponse(request, "complete.html", {})

    @app.post("/logout")
    async def logout(request: Request):
        f = await request.form()
        await api(request, "DELETE", "/admin/v1/session", csrf=str(f.get("csrf", "")))
        r = RedirectResponse("/login", 303)
        r.delete_cookie(COOKIE, path="/", secure=True, httponly=True, samesite="strict")
        r.headers["clear-site-data"] = '"cache", "storage"'
        return r

    # ---- 頁面 ----
    async def overview_ctx(request: Request) -> dict:
        q = request.query_params
        hours = q.get("hours") if q.get("hours") in ("6", "24", "72") else "24"
        params = {"project": q.get("project"), "alias": q.get("alias"), "hours": hours}
        d = await api(request, "GET", "/admin/v1/overview", params=params)
        return {"d": d, "chart": trend_bars(d["trend"], d["trend_hours"], d["as_of"]), "filters": params}

    @app.get("/")
    async def overview(request: Request):
        user = await me(request)
        ctx = await overview_ctx(request)
        options = await api(request, "GET", "/admin/v1/projects")
        return await page(request, "overview.html", user=user, options=options, **ctx)

    @app.get("/partials/overview")
    async def overview_partial(request: Request):
        return templates.TemplateResponse(request, "_overview.html", await overview_ctx(request))

    @app.get("/projects")
    async def projects(request: Request):
        return await page(request, "projects.html", d=await api(request, "GET", "/admin/v1/projects"))

    @app.post("/projects/{project_id}/quota")
    async def quota(project_id: str, request: Request):
        f = await request.form()
        g = {
            k: str(f.get(k, ""))
            for k in ("hourly", "daily", "monthly", "rpm", "concurrency", "reason", "base", "idem", "csrf")
        }
        payload = {
            "project_id": project_id,
            "allowed_aliases": [str(a) for a in f.getlist("aliases")],
            "hourly_microusd": to_micro(g["hourly"], "hourly"),
            "daily_microusd": to_micro(g["daily"], "daily"),
            "monthly_microusd": to_micro(g["monthly"], "monthly"),
            "requests_per_minute": to_int(g["rpm"], "rpm"),
            "concurrency": to_int(g["concurrency"], "concurrency"),
        }
        if f.get("step") != "confirm":
            d = await api(request, "GET", "/admin/v1/projects")
            p = next((x for x in d["projects"] if x["id"] == project_id), None)
            if p is None:
                raise GatewayError(404, "not_found", "查無專案。")
            return await page(request, "quota_confirm.html", p=p, new=payload, f=g)
        r = await propose(request, "quota", payload, g)
        return done("/projects", "applied" if r["status"] == "approved" else "proposed")

    async def propose(request: Request, kind: str, payload: dict, f: dict) -> dict:
        body = {
            "kind": kind,
            "payload": payload,
            "base_version": f.get("base") or "-",
            "reason": f.get("reason", ""),
            "idempotency_key": f.get("idem", ""),
        }
        return await api(request, "POST", "/admin/v1/changes", body, csrf=f.get("csrf", ""))

    @app.post("/changes/{kind}")
    async def change(kind: str, request: Request):
        f = {k: str(v) for k, v in (await request.form()).items()}
        if kind == "alias_switch":
            payload = {"alias": f.get("alias"), "version": to_int(f.get("version", ""), "version")}
        elif kind == "lift_suspension":
            payload = {"suspension_id": f.get("suspension_id")}
        elif kind == "activate_secret":
            payload = {"secret_id": f.get("secret_id")}
        elif kind == "resolve_pending":
            p, o = (to_int(f.get(k, ""), k) or 0 for k in ("prompt_tokens", "output_tokens"))
            usage = {
                "prompt_tokens": p,
                "completion_tokens": o,
                "total_tokens": p + o,
                "cached_tokens": 0,
                "billable_output_tokens": o,
            }
            payload = {"request_id": f.get("request_id"), "usage": usage}
        else:
            raise GatewayError(404, "not_found", "不支援的變更。")
        await propose(request, kind, payload, f)
        return done("/reviews", "proposed")

    @app.get("/keys")
    async def keys(request: Request):
        q = request.query_params
        params = {k: q.get(k) for k in ("project", "owner", "status")}
        d = await api(request, "GET", "/admin/v1/keys", params=params)
        options = await api(request, "GET", "/admin/v1/projects")
        return await page(request, "keys.html", d=d, options=options, filters=params)

    def key_limits(f) -> dict:
        return {f"{k}_microusd": to_micro(str(f.get(k, "")), k) for k in ("hourly", "daily")}

    @app.post("/keys")
    async def issue(request: Request):
        f = await request.form()
        project, _, _ = str(f.get("project_id", "")).partition("|")
        body = {
            "project_id": project,
            "owner": str(f.get("owner", "")),
            "days": to_int(str(f.get("days", "")), "days") or 0,
            "allowed_aliases": [str(a) for a in f.getlist("aliases")] or None,
            **key_limits(f),
        }
        r = await api(request, "POST", "/admin/v1/keys", body, csrf=str(f.get("csrf", "")))
        return await page(request, "key_created.html", k=r)

    @app.post("/keys/{public_id}/{action}")
    async def key_action(public_id: str, action: str, request: Request):
        f = await request.form()
        csrf = str(f.get("csrf", ""))
        base = f"/admin/v1/keys/{public_id}"
        if action == "rotate":
            hours = to_int(str(f.get("overlap", "")), "overlap") or 0
            r = await api(request, "POST", f"{base}/rotate", {"overlap_hours": hours}, csrf=csrf)
            return await page(request, "key_created.html", k=r)
        if action == "limits":
            body = key_limits(f) | {
                "base_version": to_int(str(f.get("base", "")), "base") or 0,
                "reason": str(f.get("reason", "")),
            }
            await api(request, "POST", f"{base}/limits", body, csrf=csrf)
            return done("/keys", "key_limits")
        if action == "revoke":
            await api(request, "POST", f"{base}/revoke", {"reason": str(f.get("reason", ""))}, csrf=csrf)
            return done("/keys", "key_revoked")
        raise GatewayError(404, "not_found", "不支援的操作。")

    @app.get("/costs")
    async def costs(request: Request):
        return await page(request, "costs.html", d=await api(request, "GET", "/admin/v1/costs"))

    @app.post("/costs/reconcile")
    async def rerun(request: Request):
        f = await request.form()
        hours = to_int(str(f.get("hours", "")), "hours") or 0
        await api(
            request, "POST", "/admin/v1/reconcile", {"lookback_hours": hours}, csrf=str(f.get("csrf", ""))
        )
        return done("/costs", "reconcile_queued")

    @app.post("/system/google-check")
    async def google_check(request: Request):
        f = await request.form()
        await api(request, "POST", "/admin/v1/google-checks", {}, csrf=str(f.get("csrf", "")))
        return done("/system", "check_queued")

    @app.get("/incidents")
    async def incidents(request: Request):
        d = await api(request, "GET", "/admin/v1/incidents")
        system = await api(request, "GET", "/admin/v1/system")
        options = await api(request, "GET", "/admin/v1/projects")
        return await page(request, "incidents.html", d=d, system=system, options=options)

    @app.post("/incidents/suspend")
    async def suspend(request: Request):
        f = {k: str(v) for k, v in (await request.form()).items()}
        scope, _, target = f.get("target", "").partition(":")
        body = {
            "scope_type": scope,
            "scope_id": f.get("credential", "").strip() or target,
            "reason": f.get("reason", ""),
        }
        await api(request, "POST", "/admin/v1/suspensions", body, csrf=f.get("csrf", ""))
        return done("/incidents", "suspended")

    @app.post("/incidents/revoke")
    async def revoke(request: Request):
        f = {k: str(v) for k, v in (await request.form()).items()}
        body = {k: f.get(k, "") for k in ("secret_id", "reason", "totp")}
        await api(request, "POST", "/admin/v1/revocations", body, csrf=f.get("csrf", ""))
        return done("/incidents", "revocation_queued")

    @app.post("/incidents/{incident_id}")
    async def incident(incident_id: str, request: Request):
        f = {k: str(v) for k, v in (await request.form()).items()}
        body = {"action": f.get("action", ""), "note": f.get("note", "")}
        await api(request, "POST", f"/admin/v1/incidents/{incident_id}", body, csrf=f.get("csrf", ""))
        return done("/incidents", "incident_updated")

    @app.get("/system")
    async def system(request: Request):
        return await page(request, "system.html", d=await api(request, "GET", "/admin/v1/system"))

    @app.get("/reviews")
    async def reviews(request: Request):
        q = request.query_params
        params = {"project": q.get("project"), "target": (q.get("target") or "").strip()}
        for k in ("since", "until"):
            if q.get(k):
                try:
                    params[k] = (
                        datetime.fromisoformat(q[k]).replace(tzinfo=ZoneInfo("Asia/Taipei")).isoformat()
                    )
                except ValueError:
                    raise GatewayError(400, "invalid_value", "時間格式錯誤。", k) from None
        d = await api(request, "GET", "/admin/v1/changes")
        log_ = await api(request, "GET", "/admin/v1/audit", params=params)
        return await page(request, "reviews.html", d=d, log=log_, q=q)

    @app.post("/reviews/{change_id}")
    async def review(change_id: str, request: Request):
        f = {k: str(v) for k, v in (await request.form()).items()}
        approve = f.get("decision") == "approve"
        body = {"approve": approve, "note": f.get("note", "")}
        await api(request, "POST", f"/admin/v1/changes/{change_id}/review", body, csrf=f.get("csrf", ""))
        return done("/reviews", "approved" if approve else "rejected")

    return app
