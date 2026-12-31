"""C 的兩個 mTLS 監聽端：資料介面只接受 B，管理介面只接受 VM 2 內部元件。"""

import asyncio
import contextlib
import hashlib
import json
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated

import psycopg
from fastapi import Depends, FastAPI, Header, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from psycopg_pool import PoolTimeout
from pydantic import AwareDatetime, Field

from ..common import log
from ..common.errors import GatewayError, control_unavailable
from .control import ControlService
from .identity import Identity, Session
from .service import AuthorizationService, AuthorizeIn, In, PresendIn, RedeemIn, SettleIn


def _install_handlers(app: FastAPI) -> None:
    @app.exception_handler(GatewayError)
    def _gateway(_: Request, exc: GatewayError):
        return JSONResponse(exc.body(), exc.status)

    @app.exception_handler(RequestValidationError)
    def _validation(_: Request, exc: RequestValidationError):
        # 不回顯輸入值
        loc = ".".join(str(x) for x in exc.errors()[0]["loc"][1:]) if exc.errors() else None
        return JSONResponse(GatewayError(400, "invalid_request", "請求格式錯誤。", loc).body(), 400)

    def _db(_: Request, exc: Exception):
        log.event("authorization", "database_error", error=type(exc).__name__)
        return JSONResponse(control_unavailable().body(), 503)

    app.add_exception_handler(psycopg.Error, _db)
    app.add_exception_handler(PoolTimeout, _db)


def require_cn(*names: str):
    def check(request: Request) -> str:
        cn = getattr(request.state, "peer_cn", None)
        if cn not in names:
            log.event("authorization", "peer_rejected", cn=cn, path=request.url.path)
            raise GatewayError(403, "peer_not_allowed", "工作負載身分不允許此操作。")
        return cn

    return check


class KeyIn(In):
    virtual_key: str = Field(max_length=256)


class StatusIn(KeyIn):
    request_id: str = Field(max_length=64)


class StreamIn(In):
    request_id: str
    output_token_estimate: int = Field(ge=0)


def data_app(svc: AuthorizationService) -> FastAPI:
    app = FastAPI(
        title="LLM Gateway 授權資料介面",
        docs_url=None,
        redoc_url=None,
        dependencies=[Depends(require_cn("credential-proxy"))],
    )
    _install_handlers(app)

    @app.get("/data/v1/health")
    def health():
        with svc.pool.connection() as conn:
            conn.execute("SELECT 1")
        return {"ok": True}

    @app.get("/data/v1/routes")
    def routes():
        return {"routes": svc.routes()}

    @app.post("/data/v1/models")
    def models(body: KeyIn):
        return {"models": svc.models(body.virtual_key)}

    @app.post("/data/v1/request-status")
    def status(body: StatusIn):
        return svc.request_status(body.virtual_key, body.request_id)

    @app.post("/data/v1/authorize")
    def authorize(body: AuthorizeIn):
        return svc.authorize(body)

    @app.post("/data/v1/redeem")
    def redeem(body: RedeemIn):
        return svc.redeem(body)

    @app.post("/data/v1/presend")
    def presend(body: PresendIn):
        return svc.presend(body)

    @app.post("/data/v1/stream-check")
    def stream_check(body: StreamIn):
        return svc.stream_check(body.request_id, body.output_token_estimate)

    @app.post("/data/v1/settle")
    def settle(body: SettleIn):
        return svc.settle(body)

    return app


class LoginIn(In):
    username: str = Field(max_length=128)
    password: str = Field(max_length=256)
    totp: str = Field(max_length=8)


class OidcIn(In):
    id_token: str = Field(max_length=16384)
    nonce: str = Field(max_length=256)


class IssueIn(In):
    project_id: str
    owner: str = Field(max_length=128)
    days: int
    allowed_aliases: list[str] | None = None
    hourly_microusd: int | None = Field(default=None, ge=0)
    daily_microusd: int | None = Field(default=None, ge=0)


class RotateIn(In):
    overlap_hours: int


class ReasonIn(In):
    reason: str = Field(max_length=500)


class KeyLimitsIn(ReasonIn):
    """兩個額度都必填；null 表示只受硬上限約束。"""

    hourly_microusd: int | None = Field(ge=0)
    daily_microusd: int | None = Field(ge=0)
    base_version: int


class ChangeIn(ReasonIn):
    kind: str
    payload: dict
    base_version: str = Field(max_length=32)
    idempotency_key: str


class ReviewIn(In):
    approve: bool
    note: str = Field(default="", max_length=500)


class SuspendIn(ReasonIn):
    scope_type: str
    scope_id: str = Field(max_length=128)


class ReconcileIn(In):
    lookback_hours: int = 72


class RevokeIn(ReasonIn):
    secret_id: str
    totp: str = Field(default="", max_length=8)


class IncidentIn(In):
    action: str
    note: str = Field(default="", max_length=500)


class SecretIn(In):
    id: str = Field(max_length=128)
    provider: str
    endpoint_id: str
    version: int = Field(gt=0)
    environment: str
    ciphertext: str
    nonce: str
    tag: str
    wrapped_dek: str
    kms_key: str
    external_key_name: str


class HeartbeatIn(In):
    policy_version: int | None
    policy_digest: str | None
    detail: dict


class AlertIn(In):
    type: str = Field(max_length=64)
    severity: str = Field(pattern="^(low|high|critical)$")
    scope_type: str = Field(pattern="^(global|provider|project|credential|model)$")
    scope_id: str
    summary: str = Field(max_length=300)
    suspend: bool = False
    revoke: bool = False


def admin_app(ctl: ControlService) -> FastAPI:
    app = FastAPI(title="LLM Gateway 管理 API", docs_url=None, redoc_url=None)
    _install_handlers(app)
    ident = ctl.identity
    human = Depends(require_cn("console", "cli"))

    def session(
        authorization: Annotated[str, Header()] = "",
        x_background_refresh: Annotated[str | None, Header()] = None,
        _cn: str = human,
    ) -> Session:
        scheme, _, token = authorization.partition(" ")
        if scheme.lower() != "bearer" or not token:
            raise GatewayError(401, "session_expired", "請先登入。")
        return ident.session(token, touch=x_background_refresh is None)

    def writer(
        request: Request,
        s: Annotated[Session, Depends(session)],
        x_csrf_token: Annotated[str, Header()] = "",
    ) -> Session:
        """C 端再次核對 CSRF，不依賴 F 的檢查。"""
        import hmac

        if not hmac.compare_digest(x_csrf_token, s.csrf):
            raise GatewayError(403, "csrf_failed", "請重新載入頁面後再試。")
        return s

    S = Annotated[Session, Depends(session)]
    W = Annotated[Session, Depends(writer)]

    @app.post("/admin/v1/session", dependencies=[human])
    def login(b: LoginIn):
        return ctl.audited(
            b.username[:64], "login", lambda: ident.login_local(b.username, b.password, b.totp)
        )

    @app.post("/admin/v1/session/oidc", dependencies=[human])
    def login_oidc(b: OidcIn):
        return ctl.audited("sso", "login", lambda: ident.login_oidc(b.id_token, b.nonce))

    @app.get("/admin/v1/session")
    def me(s: S):
        return {
            "username": s.username,
            "roles": sorted(s.roles),
            "projects": sorted(s.projects),
            "csrf": s.csrf,
            "local": s.local,
        }

    @app.delete("/admin/v1/session")
    def logout(s: W, authorization: Annotated[str, Header()]):
        ident.logout(authorization.partition(" ")[2])
        return {"ok": True}

    @app.get("/admin/v1/overview")
    def overview(s: S, project: str | None = None, alias: str | None = None, hours: int = 24):
        return ctl.overview(s, project, alias, hours)

    @app.get("/admin/v1/projects")
    def projects(s: S):
        return ctl.projects(s)

    @app.get("/admin/v1/keys")
    def keys(s: S, project: str | None = None, owner: str | None = None, status: str | None = None):
        return ctl.keys(s, project, owner, status)

    @app.post("/admin/v1/keys")
    def issue(b: IssueIn, s: W):
        return ctl.audited(
            s.username,
            "key_issued",
            lambda: ctl.issue_key(
                s, b.project_id, b.owner, b.days, b.allowed_aliases, b.daily_microusd, b.hourly_microusd
            ),
            target=b.project_id,
        )

    @app.post("/admin/v1/keys/{public_id}/rotate")
    def rotate(public_id: str, b: RotateIn, s: W):
        return ctl.audited(
            s.username, "key_rotated", lambda: ctl.rotate_key(s, public_id, b.overlap_hours), target=public_id
        )

    @app.post("/admin/v1/keys/{public_id}/limits")
    def key_limits(public_id: str, b: KeyLimitsIn, s: W):
        limits = {"hourly_microusd": b.hourly_microusd, "daily_microusd": b.daily_microusd}
        return ctl.audited(
            s.username,
            "key_limits",
            lambda: ctl.set_key_limits(s, public_id, limits, b.base_version, b.reason),
            target=public_id,
        )

    @app.post("/admin/v1/keys/{public_id}/revoke")
    def revoke(public_id: str, b: ReasonIn, s: W):
        return ctl.audited(
            s.username, "key_revoked", lambda: ctl.revoke_key(s, public_id, b.reason), target=public_id
        )

    @app.get("/admin/v1/costs")
    def costs(s: S):
        return ctl.costs(s)

    @app.post("/admin/v1/reconcile")
    def reconcile(b: ReconcileIn, s: W):
        return ctl.audited(
            s.username, "reconcile_requested", lambda: ctl.request_reconcile(s, b.lookback_hours)
        )

    @app.post("/admin/v1/google-checks")
    def google_check(s: W):
        return ctl.audited(s.username, "google_check", lambda: ctl.request_google_check(s))

    @app.get("/admin/v1/incidents")
    def incidents(s: S):
        return ctl.incidents(s)

    @app.post("/admin/v1/incidents/{incident_id}")
    def incident(incident_id: str, b: IncidentIn, s: W):
        return ctl.audited(
            s.username,
            f"incident_{b.action[:20]}",
            lambda: ctl.incident_action(s, incident_id, b.action, b.note),
            target=incident_id,
        )

    @app.post("/admin/v1/suspensions")
    def suspend(b: SuspendIn, s: W):
        return ctl.audited(
            s.username,
            "suspend",
            lambda: ctl.emergency_suspend(s, b.scope_type, b.scope_id, b.reason),
            target=f"{b.scope_type}:{b.scope_id}",
        )

    @app.post("/admin/v1/revocations")
    def revocations(b: RevokeIn, s: W):
        return ctl.audited(
            s.username,
            "revoke_upstream",
            lambda: ctl.revoke_upstream(s, b.secret_id, b.reason, b.totp),
            target=b.secret_id,
        )

    @app.get("/admin/v1/changes")
    def changes(s: S):
        return ctl.changes(s)

    @app.post("/admin/v1/changes")
    def propose(b: ChangeIn, s: W):
        return ctl.audited(
            s.username,
            f"change_{b.kind[:20]}",
            lambda: ctl.propose(s, b.kind, b.payload, b.base_version, b.reason, b.idempotency_key),
        )

    @app.post("/admin/v1/changes/{change_id}/review")
    def review(change_id: str, b: ReviewIn, s: W):
        return ctl.audited(
            s.username, "review", lambda: ctl.review(s, change_id, b.approve, b.note), target=change_id
        )

    @app.get("/admin/v1/system")
    def system(s: S):
        return ctl.system(s)

    @app.get("/admin/v1/audit")
    def audit_log(
        s: S,
        project: str | None = None,
        target: str | None = None,
        since: AwareDatetime | None = None,
        until: AwareDatetime | None = None,
    ):
        return ctl.audit_entries(s, project, target, since, until)

    @app.post("/admin/v1/secrets", dependencies=[Depends(require_cn("cli"))])
    def import_secret(b: SecretIn, s: W):
        return ctl.audited(
            s.username, "secret_imported", lambda: ctl.import_secret(s, b.model_dump()), target=b.id
        )

    @app.post("/control/v1/heartbeat")
    def heartbeat(b: HeartbeatIn, cn: Annotated[str, Depends(require_cn("monitor"))]):
        return ctl.heartbeat(cn, b.policy_version, b.policy_digest, b.detail)

    @app.post("/control/v1/alerts", dependencies=[Depends(require_cn("monitor"))])
    def alerts(b: AlertIn):
        return ctl.monitor_alert(b.model_dump())

    @app.get("/admin/v1/health", dependencies=[Depends(require_cn("console", "cli", "monitor"))])
    def health():
        with ctl.pool.connection() as conn:
            conn.execute("SELECT 1")
        return {"ok": True}

    return app


class AuditExporter:
    """把稽核列以雜湊鏈追加到匯出目錄，由日誌收集器送往異地。"""

    def __init__(self, pool, directory: Path):
        self.pool = pool
        self.path = directory / "audit.jsonl"
        self.prev = "0" * 64
        if self.path.exists():
            lines = self.path.read_text(encoding="utf-8").splitlines()
            if lines:
                self.prev = json.loads(lines[-1])["chain"]

    def run_once(self) -> int:
        now = datetime.now(UTC)
        with self.pool.connection() as conn:
            rows = conn.execute(
                "SELECT a.* FROM audit_log a WHERE NOT EXISTS (SELECT 1 FROM audit_exports e WHERE"
                " e.audit_id=a.id) ORDER BY a.id LIMIT 500"
            ).fetchall()
            if not rows:
                return 0
            with self.path.open("a", encoding="utf-8") as f:
                for r in rows:
                    body = json.dumps(r, ensure_ascii=False, sort_keys=True, default=str)
                    self.prev = hashlib.sha256((self.prev + body).encode()).hexdigest()
                    f.write(
                        json.dumps({"chain": self.prev, "entry": json.loads(body)}, ensure_ascii=False) + "\n"
                    )
                f.flush()
                os.fsync(f.fileno())
            with conn.cursor() as cur:
                cur.executemany("INSERT INTO audit_exports VALUES (%s,%s)", [(r["id"], now) for r in rows])
        return len(rows)


async def periodic(seconds: float, name: str, fn) -> None:
    while True:
        try:
            await asyncio.to_thread(fn)
        except Exception as exc:  # noqa: BLE001 - 背景工作不得終止服務；僅記錄類型
            log.event("authorization", "background_error", job=name, error=type(exc).__name__)
        await asyncio.sleep(seconds)


@contextlib.asynccontextmanager
async def background(svc: AuthorizationService, export_dir: str | None):
    tasks = [asyncio.create_task(periodic(5, "sweep", svc.sweep))]
    if export_dir:
        Path(export_dir).mkdir(parents=True, exist_ok=True)
        exporter = AuditExporter(svc.pool, Path(export_dir))
        tasks.append(asyncio.create_task(periodic(5, "audit_export", exporter.run_once)))
    try:
        yield
    finally:
        for t in tasks:
            t.cancel()


def build(pool, policies, now=None) -> tuple[AuthorizationService, ControlService]:
    svc = AuthorizationService(pool, policies, now)
    return svc, ControlService(svc, Identity(pool, svc.now))
