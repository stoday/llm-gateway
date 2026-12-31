"""C：授權、原子預留、一次性核銷與唯一結算（PRD 2.3、3.3、5.2）。

本模組從不接觸供應商金鑰明文，也不信任 A 或 B 自報的身分與費用。
"""

from __future__ import annotations

import hashlib
import secrets
import uuid
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

import psycopg
from psycopg.types.json import Jsonb
from psycopg_pool import ConnectionPool, PoolTimeout
from pydantic import BaseModel, ConfigDict, Field

from ..common import log
from ..common.db import new_id
from ..common.errors import GatewayError
from ..common.money import day_and_month, token_cost
from ..policy import Limits, PolicyError, PolicyStore, SecurityPolicy

IN_FLIGHT = ("reserved", "redeemed", "sending")
OPEN = (*IN_FLIGHT, "pending_review")
STALE_GRACE = timedelta(seconds=15)


class In(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class AuthorizeIn(In):
    request_id: str = Field(pattern=r"^req_[0-9a-f]{32}$")
    virtual_key: str = Field(max_length=256)
    idempotency_key: str | None = Field(default=None, min_length=1, max_length=255)
    alias: str = Field(max_length=128)
    # B 無法映射別名時僅送出 alias，由 C 決定應回 401 或 403
    alias_version: int | None = None
    provider: str | None = None
    profile_version: int | None = None
    endpoint_id: str | None = None
    adapter_type: str | None = None
    adapter_version: int | None = None
    model_id: str | None = None
    price_version: str | None = None
    fingerprint: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    input_token_bound: int = Field(default=0, ge=0)
    max_output: int = Field(default=0, ge=0)
    cost_bound_microusd: int = Field(default=0, ge=0)


class RedeemIn(In):
    request_id: str
    ticket: str = Field(max_length=128)
    alias: str
    alias_version: int
    provider: str
    profile_version: int
    endpoint_id: str
    adapter_type: str
    adapter_version: int
    model_id: str
    price_version: str
    max_output: int
    fingerprint: str
    worker_instance: str = Field(max_length=64)


class PresendIn(In):
    request_id: str
    worker_instance: str


class Usage(In):
    prompt_tokens: int = Field(ge=0)
    completion_tokens: int = Field(ge=0)
    total_tokens: int = Field(ge=0)
    cached_tokens: int = Field(default=0, ge=0)
    billable_output_tokens: int = Field(ge=0)


class SettleIn(In):
    request_id: str
    outcome: str = Field(pattern="^(completed|not_sent|unknown)$")
    reason: str = Field(max_length=64)
    usage: Usage | None = None


def denied(code: str, message: str, status: int = 429, param: str | None = None) -> GatewayError:
    return GatewayError(status, code, message, param)


def unavailable(code: str, message: str) -> GatewayError:
    return GatewayError(503, code, message)


def digest_secret(secret: str) -> bytes:
    """秘密為 256 位元亂數，單次雜湊即足以抵抗離線猜測。"""
    return hashlib.sha256(secret.encode("utf-8")).digest()


def sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def cost_bound(price: dict, input_tokens: int, max_output: int, reasoning_bound: int) -> int:
    return token_cost(input_tokens, price["input_microusd_per_m"]) + token_cost(
        max_output + reasoning_bound, price["output_microusd_per_m"]
    )


def actual_cost(price: dict, usage: Usage) -> int:
    cached = min(usage.cached_tokens, usage.prompt_tokens)
    cached_rate = price["cached_input_microusd_per_m"]
    if cached_rate is None:
        cached_rate = price["input_microusd_per_m"]
    return (
        token_cost(usage.prompt_tokens - cached, price["input_microusd_per_m"])
        + token_cost(cached, cached_rate)
        + token_cost(usage.billable_output_tokens, price["output_microusd_per_m"])
    )


def audit(conn, now, actor, action, result, **kw) -> None:
    conn.execute(
        "INSERT INTO audit_log (at, actor, action, result, project_id, target, request_id, reason, before,"
        " after, policy_version) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
        (
            now,
            actor,
            action,
            result,
            kw.get("project_id"),
            kw.get("target"),
            kw.get("request_id"),
            kw.get("reason"),
            Jsonb(kw["before"]) if kw.get("before") is not None else None,
            Jsonb(kw["after"]) if kw.get("after") is not None else None,
            kw.get("policy_version"),
        ),
    )


def open_incident(conn, now, type_, severity, scope_type, scope_id, summary, request_id=None) -> str:
    """同一範圍的未結事件只累加次數；嚴重度只升不降。"""
    row = conn.execute(
        "INSERT INTO incidents (id,type,severity,scope_type,scope_id,request_id,summary,created_at,updated_at)"
        " VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)"
        " ON CONFLICT (type, scope_type, scope_id) WHERE status <> 'closed'"
        " DO UPDATE SET occurrences = incidents.occurrences + 1, updated_at = excluded.updated_at,"
        " severity = CASE WHEN array_position(ARRAY['low','high','critical'], excluded.severity)"
        "  > array_position(ARRAY['low','high','critical'], incidents.severity)"
        "  THEN excluded.severity ELSE incidents.severity END"
        " RETURNING id, occurrences",
        (new_id("inc"), type_, severity, scope_type, scope_id, request_id, summary, now, now),
    ).fetchone()
    if row["occurrences"] == 1:
        conn.execute(
            "INSERT INTO incident_events (incident_id,actor,action,detail,created_at)"
            " VALUES (%s,'system','opened',%s,%s)",
            (row["id"], summary, now),
        )
    return row["id"]


def suspend(conn, now, scope_type, scope_id, source, reason, incident_id=None) -> bool:
    row = conn.execute(
        "INSERT INTO suspensions (id,scope_type,scope_id,source,reason,incident_id,created_at)"
        " VALUES (%s,%s,%s,%s,%s,%s,%s)"
        " ON CONFLICT (scope_type,scope_id,source) WHERE lifted_at IS NULL DO NOTHING RETURNING id",
        (new_id("sus"), scope_type, scope_id, source, reason, incident_id, now),
    ).fetchone()
    return row is not None


def current_settings(conn, project_id: str) -> dict | None:
    return conn.execute(
        "SELECT * FROM project_settings WHERE project_id=%s ORDER BY version DESC LIMIT 1", (project_id,)
    ).fetchone()


# 專案與單把虛擬金鑰可自行設定的軟性額度，皆不得超過簽署政策的硬上限
QUOTA_FIELDS = (
    "hourly_microusd",
    "daily_microusd",
    "monthly_microusd",
    "requests_per_minute",
    "concurrency",
)
KEY_LIMIT_FIELDS = ("hourly_microusd", "daily_microusd")


def soft_limits(settings: dict) -> dict:
    return {k: settings[k] for k in QUOTA_FIELDS}


def monitor_problem(conn, now: datetime, policy: SecurityPolicy, digest: str) -> str | None:
    """監控失聯、落後或政策版本分歧時回傳代碼；None 表示可放行。"""
    hb = conn.execute("SELECT * FROM heartbeats WHERE component='monitor'").fetchone()
    if hb is None or now - hb["at"] > timedelta(seconds=policy.anomaly.heartbeat_deny_seconds):
        return "monitor_unavailable"
    if hb["policy_digest"] != digest:
        return "policy_version_mismatch"
    lag = conn.execute(
        "SELECT min(created_at) AS oldest FROM outbox_events WHERE consumed_at IS NULL"
    ).fetchone()["oldest"]
    if lag and now - lag > timedelta(seconds=policy.anomaly.event_lag_deny_seconds):
        return "monitor_lagging"
    return None


class AuthorizationService:
    def __init__(
        self, pool: ConnectionPool, policies: PolicyStore, now: Callable[[], datetime] | None = None
    ):
        self.pool = pool
        self.policies = policies
        self.now = now or (lambda: datetime.now(UTC))
        self._seen_digest: str | None = None

    # ---- 政策 ----
    def policy(self) -> tuple[SecurityPolicy, str]:
        try:
            policy, digest = self.policies.current()
        except PolicyError as exc:
            self._policy_failure(exc.code)
            raise unavailable(exc.code, "安全政策未通過驗證，已停止付費請求。") from None
        if digest != self._seen_digest:
            self._register_policy(policy, digest)
        return policy, digest

    def _register_policy(self, policy: SecurityPolicy, digest: str) -> None:
        now = self.now()
        with self.pool.connection() as conn:
            top = conn.execute(
                "SELECT version, digest FROM policy_versions WHERE component='authorization'"
                " ORDER BY version DESC LIMIT 1"
            ).fetchone()
            if top and (
                policy.version < top["version"]
                or (policy.version == top["version"] and digest != top["digest"])
            ):
                raise unavailable("policy_rollback", "安全政策版本低於已核准版本，已停止付費請求。")
            inserted = conn.execute(
                "INSERT INTO policy_versions VALUES (%s,%s,'authorization',%s) ON CONFLICT DO NOTHING RETURNING 1",
                (policy.version, digest, now),
            ).fetchone()
            if inserted:
                audit(
                    conn,
                    now,
                    "authorization",
                    "policy_loaded",
                    "ok",
                    target=digest,
                    policy_version=policy.version,
                )
        self._seen_digest = digest

    def _policy_failure(self, code: str) -> None:
        log.event("authorization", "policy_rejected", code=code)
        try:
            with self.pool.connection() as conn:
                open_incident(
                    conn, self.now(), code, "critical", "global", "*", "硬性政策驗證失敗，付費請求已停止。"
                )
        except (psycopg.Error, PoolTimeout):
            pass

    # ---- 身分 ----
    def authenticate(self, conn, virtual_key: str) -> dict:
        parts = virtual_key.split("_")
        public_id = f"vk_{parts[1]}" if len(parts) == 3 and parts[0] == "vk" else ""
        secret = parts[2] if public_id else ""
        row = conn.execute("SELECT * FROM credentials WHERE public_id=%s", (public_id,)).fetchone()
        expected = bytes(row["digest"]) if row else bytes(32)
        ok = secrets.compare_digest(digest_secret(secret), expected)
        now = self.now()
        if not (ok and row) or (row["revoked_at"] and row["revoked_at"] <= now) or row["expires_at"] <= now:
            raise denied("invalid_api_key", "憑證無效、已到期或已撤銷。", 401)
        return row

    def _suspension(self, conn, provider, project, credential, alias) -> dict | None:
        return conn.execute(
            "SELECT scope_type, source FROM suspensions WHERE lifted_at IS NULL AND (scope_type='global'"
            " OR (scope_type='provider' AND scope_id=%s) OR (scope_type='project' AND scope_id=%s)"
            " OR (scope_type='credential' AND scope_id=%s) OR (scope_type='model' AND scope_id=%s))"
            " ORDER BY scope_type LIMIT 1",
            (provider, project, credential, alias),
        ).fetchone()

    def _allowed_aliases(self, conn, cred: dict) -> list[str]:
        settings = current_settings(conn, cred["project_id"])
        if settings is None:
            return []
        allowed = set(settings["allowed_aliases"])
        if cred["allowed_aliases"] is not None:
            allowed &= set(cred["allowed_aliases"])
        return sorted(allowed)

    @staticmethod
    def route_row(conn, alias: str) -> dict | None:
        return conn.execute(
            "SELECT a.*, p.endpoint_id, p.adapter_type, p.adapter_version, p.capabilities, p.verification,"
            " p.native_approval, r.input_microusd_per_m, r.output_microusd_per_m,"
            " r.cached_input_microusd_per_m, r.effective_at"
            " FROM active_aliases x JOIN model_aliases a USING (alias, version)"
            " JOIN provider_profiles p ON p.provider=a.provider AND p.version=a.profile_version"
            " JOIN prices r ON r.version=a.price_version AND r.provider=a.provider AND r.model_id=a.model_id"
            " WHERE x.alias=%s",
            (alias,),
        ).fetchone()

    @staticmethod
    def route_usable(route: dict | None, policy: SecurityPolicy, now: datetime) -> bool:
        """未驗證能力、未核准模型、缺費率或尚未實作的原生路由一律不可用。"""
        return bool(
            route
            and route["verification"] == "verified"
            and route["adapter_type"] == "openai_compatible"
            and route["effective_at"] <= now
            and policy.approved(route["provider"], route["endpoint_id"], route["model_id"])
        )

    def routes(self) -> list[dict]:
        policy, _ = self.policy()
        keys = (
            "alias version provider profile_version endpoint_id adapter_type adapter_version model_id"
            " price_version default_max_output max_output reasoning_token_bound capabilities"
            " input_microusd_per_m output_microusd_per_m"
        ).split()
        with self.pool.connection() as conn:
            out = []
            for r in conn.execute("SELECT alias FROM active_aliases ORDER BY alias").fetchall():
                route = self.route_row(conn, r["alias"])
                if self.route_usable(route, policy, self.now()):
                    item = {k: route[k] for k in keys}
                    approved = policy.approved(route["provider"], route["endpoint_id"], route["model_id"])
                    item["max_output"] = min(
                        route["max_output"], approved.max_output_tokens, policy.request.max_output_tokens
                    )
                    item["default_max_output"] = min(route["default_max_output"], item["max_output"])
                    out.append(item)
            return out

    def models(self, virtual_key: str) -> list[dict]:
        policy, _ = self.policy()
        with self.pool.connection() as conn:
            cred = self.authenticate(conn, virtual_key)
            out = []
            for alias in self._allowed_aliases(conn, cred):
                route = self.route_row(conn, alias)
                if self.route_usable(route, policy, self.now()) and not self._suspension(
                    conn, route["provider"], cred["project_id"], cred["public_id"], alias
                ):
                    out.append({"id": alias, "created": int(route["created_at"].timestamp())})
            return out

    def request_status(self, virtual_key: str, request_id: str) -> dict:
        with self.pool.connection() as conn:
            cred = self.authenticate(conn, virtual_key)
            r = conn.execute(
                "SELECT * FROM requests WHERE request_id=%s AND project_id=%s",
                (request_id, cred["project_id"]),
            ).fetchone()
        if r is None:
            raise denied("request_not_found", "查無此請求。", 404)
        usage = r["usage"] and {
            k: r["usage"][k] for k in ("prompt_tokens", "completion_tokens", "total_tokens")
        }
        return {
            "id": r["request_id"],
            "object": "gateway.request",
            "model": r["alias"],
            "status": r["state"],
            "reason": r["reason"],
            "created": int(r["created_at"].timestamp()),
            "usage": usage,
            "reserved_microusd": r["reserved_microusd"],
            "settled_microusd": r["settled_microusd"],
        }

    # ---- 預留 ----
    def authorize(self, req: AuthorizeIn) -> dict:
        try:
            return self._authorize(req)
        except GatewayError as exc:
            self._record_denial(req, exc)
            raise
        except psycopg.errors.UniqueViolation:
            exc = denied("idempotency_key_used", "冪等鍵已使用，請查詢原請求狀態。", 409, "Idempotency-Key")
            self._record_denial(req, exc)
            raise exc from None

    def _record_denial(self, req: AuthorizeIn, exc: GatewayError) -> None:
        parts = req.virtual_key.split("_")
        public_id = f"vk_{parts[1]}"[:40] if len(parts) == 3 and parts[0] == "vk" else "unknown"
        try:
            with self.pool.connection() as conn:
                known = conn.execute(
                    "SELECT project_id FROM credentials WHERE public_id=%s", (public_id,)
                ).fetchone()
                audit(
                    conn,
                    self.now(),
                    public_id if known else "unknown",
                    "authorize",
                    "denied",
                    project_id=known and known["project_id"],
                    request_id=req.request_id,
                    reason=exc.code,
                )
        except (psycopg.Error, PoolTimeout):
            log.event("authorization", "audit_write_failed", request_id=req.request_id)

    def _authorize(self, req: AuthorizeIn) -> dict:
        policy, digest = self.policy()
        now = self.now()
        with self.pool.connection() as conn:
            cred = self.authenticate(conn, req.virtual_key)
            project = cred["project_id"]
            allowed = self._allowed_aliases(conn, cred)
            route = self.route_row(conn, req.alias)
            if req.alias not in allowed or route is None:
                raise denied("model_not_allowed", "此專案未獲授權使用指定模型。", 403, "model")
            if sus := self._suspension(conn, route["provider"], project, cred["public_id"], req.alias):
                raise self._suspended(sus)
            if not self.route_usable(route, policy, now):
                raise unavailable("route_not_ready", "此模型路由尚未通過驗證或缺少核准設定。")
            if problem := monitor_problem(conn, now, policy, digest):
                raise unavailable(problem, "獨立監控目前無法確認狀態，已停止付費請求。")
            for key in (
                "provider",
                "profile_version",
                "endpoint_id",
                "adapter_type",
                "adapter_version",
                "model_id",
                "price_version",
            ):
                if getattr(req, key) != route[key]:
                    raise unavailable("route_version_mismatch", "模型路由已更新，請重新送出請求。")
            if req.alias_version != route["version"] or req.fingerprint is None:
                raise unavailable("route_version_mismatch", "模型路由已更新，請重新送出請求。")

            approved = policy.approved(route["provider"], route["endpoint_id"], route["model_id"])
            limit = min(route["max_output"], approved.max_output_tokens, policy.request.max_output_tokens)
            if not 0 < req.max_output <= limit:
                raise denied("max_tokens_exceeded", f"輸出上限不得超過 {limit}。", 400, "max_tokens")
            if req.input_token_bound > policy.request.max_input_tokens or req.input_token_bound <= 0:
                raise denied("input_too_large", "輸入內容超過單筆上限。", 413, "messages")
            cost = cost_bound(route, req.input_token_bound, req.max_output, route["reasoning_token_bound"])
            if cost != req.cost_bound_microusd:
                raise unavailable("route_version_mismatch", "費用上界不一致，請重新送出請求。")
            if cost > policy.request.max_cost_microusd:
                raise denied("request_cost_exceeded", "單筆費用上界超過硬性上限。", 400, "max_tokens")

            idem = sha(req.idempotency_key) if req.idempotency_key else None
            if idem:
                prior = conn.execute(
                    "SELECT fingerprint FROM requests WHERE credential_id=%s AND idempotency_hash=%s",
                    (cred["public_id"], idem),
                ).fetchone()
                if prior:
                    same = prior["fingerprint"] == req.fingerprint
                    raise denied(
                        "idempotency_key_used" if same else "idempotency_conflict",
                        "冪等鍵已使用，請查詢原請求狀態。" if same else "冪等鍵已用於不同內容。",
                        409,
                        "Idempotency-Key",
                    )

            token_bound = req.input_token_bound + req.max_output + route["reasoning_token_bound"]
            day, month = day_and_month(now, policy.timezone)
            self._reserve(conn, policy, now, cred, route["provider"], cost, token_bound, day, month)

            ticket = secrets.token_urlsafe(32)
            conn.execute(
                "INSERT INTO requests (request_id,credential_id,project_id,idempotency_hash,alias,alias_version,"
                "provider,profile_version,endpoint_id,adapter_type,adapter_version,model_id,price_version,"
                "policy_version,policy_digest,fingerprint,input_token_bound,max_output,token_bound,"
                "reserved_microusd,day,month,state,ticket_hash,ticket_expires_at,created_at)"
                " VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,'reserved',%s,%s,%s)",
                (
                    req.request_id,
                    cred["public_id"],
                    project,
                    idem,
                    req.alias,
                    route["version"],
                    route["provider"],
                    route["profile_version"],
                    route["endpoint_id"],
                    route["adapter_type"],
                    route["adapter_version"],
                    route["model_id"],
                    route["price_version"],
                    policy.version,
                    digest,
                    req.fingerprint,
                    req.input_token_bound,
                    req.max_output,
                    token_bound,
                    cost,
                    day,
                    month,
                    sha(ticket),
                    now + timedelta(seconds=policy.request.ticket_ttl_seconds),
                    now,
                ),
            )
            self._ledger(conn, now, req.request_id, "reserve", cost, {})
            conn.execute(
                "UPDATE credentials SET last_used_at=%s WHERE public_id=%s", (now, cred["public_id"])
            )
            return {
                "ticket": ticket,
                "reserved_microusd": cost,
                "total_timeout_seconds": policy.request.total_timeout_seconds,
            }

    @staticmethod
    def _suspended(sus: dict) -> GatewayError:
        if sus["scope_type"] in ("project", "credential"):
            return denied("access_suspended", "此專案或憑證已暫停使用。", 403)
        return unavailable("service_suspended", "此服務已由管理端暫停。")

    @staticmethod
    def _ledger(conn, now, request_id, kind, amount, detail) -> None:
        conn.execute(
            "INSERT INTO ledger_entries (request_id,kind,amount_microusd,detail,created_at) VALUES (%s,%s,%s,%s,%s)",
            (request_id, kind, amount, Jsonb(detail), now),
        )

    @staticmethod
    def _scopes(provider, project, credential) -> list[tuple[str, str]]:
        """固定的鎖定順序，避免交易互鎖。"""
        return [("global", "*"), ("provider", provider), ("project", project), ("credential", credential)]

    def effective_limits(self, conn, policy, scope_type, scope_id, cred=None) -> dict:
        if scope_type == "global":
            return policy.global_limits.model_dump()
        if scope_type == "provider":
            return policy.provider_limits.model_dump()
        if scope_type == "project":
            settings = current_settings(conn, scope_id)
            return merge_soft(policy.project_hard(scope_id), soft_limits(settings))
        return merge_soft(policy.credential_limits, {k: cred[k] for k in KEY_LIMIT_FIELDS})

    def _reserve(self, conn, policy, now, cred, provider, cost, tokens, day, month) -> None:
        scopes = self._scopes(provider, cred["project_id"], cred["public_id"])
        # 先鎖定再重讀額度與停用狀態，確保並行請求看到彼此的預留
        for st, sid in scopes:
            for period in (day, month):
                conn.execute(
                    "INSERT INTO budget_counters (scope_type,scope_id,period) VALUES (%s,%s,%s)"
                    " ON CONFLICT DO NOTHING",
                    (st, sid, period),
                )
                conn.execute(
                    "SELECT 1 FROM budget_counters WHERE scope_type=%s AND scope_id=%s AND period=%s FOR UPDATE",
                    (st, sid, period),
                )
        for st, sid in scopes:
            limits = self.effective_limits(conn, policy, st, sid, cred)
            for period, cap, name in (
                (day, limits["daily_microusd"], "daily"),
                (month, limits["monthly_microusd"], "monthly"),
            ):
                c = conn.execute(
                    "SELECT settled, reserved FROM budget_counters WHERE scope_type=%s AND scope_id=%s AND period=%s",
                    (st, sid, period),
                ).fetchone()
                if c["settled"] + c["reserved"] + cost > cap:
                    raise denied(f"{st}_{name}_budget_exceeded", "預算不足，本次請求未送出。")
            w = self._window(conn, st, sid, now)
            if w["rpm"] + 1 > limits["requests_per_minute"]:
                raise denied(f"{st}_rate_limited", "每分鐘請求數已達上限。")
            if w["tpm"] + tokens > limits["tokens_per_minute"]:
                raise denied(f"{st}_token_rate_limited", "每分鐘 Token 數已達上限。")
            if w["inflight"] + 1 > limits["concurrency"]:
                raise denied(f"{st}_concurrency_exceeded", "並行請求數已達上限。")
            if w["cost_1m"] + cost > limits["per_minute_microusd"]:
                raise denied(f"{st}_minute_budget_exceeded", "短時間消費已達上限。")
            if w["cost_5m"] + cost > limits["five_minute_microusd"]:
                raise denied(f"{st}_five_minute_budget_exceeded", "短時間消費已達上限。")
            if w["cost_1h"] + cost > limits["hourly_microusd"]:
                raise denied(f"{st}_hourly_budget_exceeded", "每小時預算不足，本次請求未送出。")
        for st, sid in scopes:
            conn.execute(
                "UPDATE budget_counters SET reserved=reserved+%s WHERE scope_type=%s AND scope_id=%s"
                " AND period = ANY(%s)",
                (cost, st, sid, [day, month]),
            )

    def spent_last_hour(self, conn, scope_type, scope_id, now) -> int:
        """近 60 分鐘已用加預留，口徑與授權檢查相同。"""
        return self._window(conn, scope_type, scope_id, now)["cost_1h"]

    @staticmethod
    def _window(conn, scope_type, scope_id, now) -> dict:
        """滾動時窗；所有未結清預留（含待查）不論建立時間都計入金額。"""
        column = {
            "global": "TRUE",
            "provider": "provider=%(sid)s",
            "project": "project_id=%(sid)s",
            "credential": "credential_id=%(sid)s",
        }[scope_type]
        return conn.execute(
            f"SELECT count(*) FILTER (WHERE created_at > %(m1)s) AS rpm,"  # noqa: S608 - 固定字串
            " coalesce(sum(token_bound) FILTER (WHERE created_at > %(m1)s AND state<>'released'),0)::bigint AS tpm,"
            " count(*) FILTER (WHERE state = ANY(%(inflight)s)) AS inflight,"
            " coalesce(sum(coalesce(settled_microusd,reserved_microusd))"
            "  FILTER (WHERE created_at > %(m1)s OR state = ANY(%(open)s)),0)::bigint AS cost_1m,"
            " coalesce(sum(coalesce(settled_microusd,reserved_microusd))"
            "  FILTER (WHERE created_at > %(m5)s OR state = ANY(%(open)s)),0)::bigint AS cost_5m,"
            " coalesce(sum(coalesce(settled_microusd,reserved_microusd)),0)::bigint AS cost_1h"
            " FROM requests WHERE (created_at > %(h1)s OR state IN ('reserved','redeemed','sending','pending_review'))"
            f" AND {column}",
            {
                "m1": now - timedelta(minutes=1),
                "m5": now - timedelta(minutes=5),
                "h1": now - timedelta(hours=1),
                "sid": scope_id,
                "inflight": list(IN_FLIGHT),
                "open": list(OPEN),
            },
        ).fetchone()

    # ---- 核銷 ----
    def redeem(self, req: RedeemIn) -> dict:
        policy, digest = self.policy()
        now = self.now()
        with self.pool.connection() as conn:
            r = self._locked(conn, req.request_id)
            if r is None or not secrets.compare_digest(sha(req.ticket), r["ticket_hash"]):
                audit(
                    conn,
                    now,
                    "credential-proxy",
                    "redeem",
                    "denied",
                    request_id=req.request_id,
                    reason="ticket",
                )
                failure = denied("ticket_invalid", "一次性授權無效。", 403)
            elif r["state"] != "reserved":
                audit(
                    conn,
                    now,
                    "credential-proxy",
                    "redeem",
                    "denied",
                    request_id=req.request_id,
                    reason="replay",
                )
                failure = denied("ticket_replayed", "一次性授權已使用。", 409)
            else:
                failure, secret = self._check_redeem(conn, req, r, policy, digest, now)
                if failure is None:
                    conn.execute(
                        "UPDATE requests SET state='redeemed', redeemed_at=%s, secret_id=%s, worker_instance=%s"
                        " WHERE request_id=%s",
                        (now, secret["id"], req.worker_instance, req.request_id),
                    )
                    return {
                        "secret": {
                            "id": secret["id"],
                            "version": secret["version"],
                            "environment": secret["environment"],
                            "provider": secret["provider"],
                            "endpoint_id": secret["endpoint_id"],
                            "ciphertext": bytes(secret["ciphertext"]).hex(),
                            "nonce": bytes(secret["nonce"]).hex(),
                            "tag": bytes(secret["tag"]).hex(),
                            "wrapped_dek": bytes(secret["wrapped_dek"]).hex(),
                            "kms_key": secret["kms_key"],
                        }
                    }
                # 票證作廢且確定未送出：退回預留，與稽核同一交易提交
                self._release(conn, now, r, failure.code)
                audit(
                    conn,
                    now,
                    "credential-proxy",
                    "redeem",
                    "denied",
                    project_id=r["project_id"],
                    request_id=req.request_id,
                    reason=failure.code,
                )
        raise failure

    def _check_redeem(self, conn, req, r, policy, digest, now):
        if now >= r["ticket_expires_at"]:
            return denied("ticket_expired", "一次性授權已過期。", 403), None
        if r["policy_digest"] != digest:
            return unavailable("policy_changed", "安全政策已更新，請重新送出請求。"), None
        fields = (
            "alias alias_version provider profile_version endpoint_id adapter_type adapter_version model_id"
            " price_version max_output fingerprint"
        ).split()
        if any(getattr(req, f) != r[f] for f in fields):
            return denied("ticket_mismatch", "實際送出內容與授權不符。", 403), None
        route = self.route_row(conn, r["alias"])
        if not self.route_usable(route, policy, now) or route["version"] != r["alias_version"]:
            return unavailable("route_version_mismatch", "模型路由已更新，請重新送出請求。"), None
        if stop := self._stopped(conn, r, policy, digest, now):
            return stop, None
        secret = conn.execute(
            "SELECT * FROM provider_secrets WHERE provider=%s AND endpoint_id=%s AND environment=%s"
            " AND status='active'",
            (r["provider"], r["endpoint_id"], policy.environment),
        ).fetchone()
        if secret is None:
            return unavailable("credential_unavailable", "供應商憑證目前不可用。"), None
        return None, secret

    def _stopped(self, conn, r, policy, digest, now) -> GatewayError | None:
        if sus := self._suspension(conn, r["provider"], r["project_id"], r["credential_id"], r["alias"]):
            return self._suspended(sus)
        cred = conn.execute(
            "SELECT revoked_at, expires_at FROM credentials WHERE public_id=%s", (r["credential_id"],)
        ).fetchone()
        if (cred["revoked_at"] and cred["revoked_at"] <= now) or cred["expires_at"] <= now:
            return denied("invalid_api_key", "憑證無效、已到期或已撤銷。", 401)
        if problem := monitor_problem(conn, now, policy, digest):
            return unavailable(problem, "獨立監控目前無法確認狀態，已停止付費請求。")
        return None

    def presend(self, req: PresendIn) -> dict:
        """送出前最後一次停用檢查，並記錄唯一一次送出許可。"""
        policy, digest = self.policy()
        now = self.now()
        with self.pool.connection() as conn:
            r = self._locked(conn, req.request_id)
            if r is None or r["state"] != "redeemed" or r["worker_instance"] != req.worker_instance:
                failure = denied("send_not_permitted", "此請求不允許送出。", 409)
            else:
                failure = self._stopped(conn, r, policy, digest, now)
                if failure is None and r["policy_digest"] != digest:
                    failure = unavailable("policy_changed", "安全政策已更新，請重新送出請求。")
                if failure is None and now - r["redeemed_at"] > timedelta(
                    seconds=policy.request.ticket_ttl_seconds
                ):
                    failure = denied("ticket_expired", "一次性授權已過期。", 403)
                if failure is None:
                    conn.execute(
                        "UPDATE requests SET state='sending', sent_at=%s WHERE request_id=%s",
                        (now, req.request_id),
                    )
                    return {"ok": True}
                self._release(conn, now, r, failure.code)
        raise failure

    def stream_check(self, request_id: str, output_token_estimate: int) -> dict:
        """串流中每數秒查核；要求停止時由 B 取消上游，預留保留至結算。"""
        policy, digest = self.policy()
        now = self.now()
        with self.pool.connection() as conn:
            r = conn.execute("SELECT * FROM requests WHERE request_id=%s", (request_id,)).fetchone()
            if r is None or r["state"] != "sending":
                return {"continue": False, "reason": "not_sending"}
            if stop := self._stopped(conn, r, policy, digest, now):
                return {"continue": False, "reason": stop.code}
            if now - r["sent_at"] > timedelta(seconds=policy.request.total_timeout_seconds):
                return {"continue": False, "reason": "total_timeout"}
            if output_token_estimate > r["max_output"]:
                return {"continue": False, "reason": "output_limit_ignored"}
        return {"continue": True}

    # ---- 結算 ----
    @staticmethod
    def _locked(conn, request_id) -> dict | None:
        return conn.execute("SELECT * FROM requests WHERE request_id=%s FOR UPDATE", (request_id,)).fetchone()

    def _emit(self, conn, now, r, type_) -> None:
        conn.execute(
            "INSERT INTO outbox_events (event_id,type,request_id,project_id,created_at) VALUES (%s,%s,%s,%s,%s)",
            (f"evt_{uuid.uuid4().hex}", type_, r["request_id"], r["project_id"], now),
        )

    def _apply_counters(self, conn, r, settled: int) -> None:
        for st, sid in self._scopes(r["provider"], r["project_id"], r["credential_id"]):
            for period in (r["day"], r["month"]):
                conn.execute(
                    "UPDATE budget_counters SET reserved=reserved-%s, settled=settled+%s"
                    " WHERE scope_type=%s AND scope_id=%s AND period=%s",
                    (r["reserved_microusd"], settled, st, sid, period),
                )

    def _release(self, conn, now, r, reason: str) -> None:
        self._apply_counters(conn, r, 0)
        conn.execute(
            "UPDATE requests SET state='released', settled_microusd=0, reason=%s, finished_at=%s WHERE request_id=%s",
            (reason, now, r["request_id"]),
        )
        self._ledger(conn, now, r["request_id"], "release", r["reserved_microusd"], {"reason": reason})
        self._emit(conn, now, r, "released")

    def _pend(self, conn, now, r, reason: str) -> None:
        conn.execute(
            "UPDATE requests SET state='pending_review', reason=%s, finished_at=%s WHERE request_id=%s",
            (reason, now, r["request_id"]),
        )
        open_incident(
            conn,
            now,
            "usage_unknown",
            "low",
            "project",
            r["project_id"],
            "有請求缺少最終用量，預留已保留待查。",
            r["request_id"],
        )
        self._emit(conn, now, r, "pending_review")

    def _settle(self, conn, now, r, usage: Usage, reason: str) -> int:
        price = conn.execute("SELECT * FROM prices WHERE version=%s", (r["price_version"],)).fetchone()
        cost = actual_cost(price, usage)
        self._apply_counters(conn, r, cost)
        conn.execute(
            "UPDATE requests SET state='settled', settled_microusd=%s, usage=%s, reason=%s, finished_at=%s"
            " WHERE request_id=%s",
            (cost, Jsonb(usage.model_dump()), reason, now, r["request_id"]),
        )
        self._ledger(
            conn,
            now,
            r["request_id"],
            "settle",
            cost,
            {"price_version": r["price_version"], "reserved": r["reserved_microusd"]},
        )
        self._emit(conn, now, r, "settled")
        if cost > r["reserved_microusd"]:
            inc = open_incident(
                conn,
                now,
                "cost_exceeded_reservation",
                "critical",
                "model",
                r["alias"],
                "實際費用超過預留，已暫停模型並待查費率。",
                r["request_id"],
            )
            suspend(conn, now, "model", r["alias"], "settlement", "實際費用超過預留", inc)
        return cost

    def settle(self, req: SettleIn, actor: str = "credential-proxy") -> dict:
        """以 request_id 冪等：終態重送只回傳既有結果。"""
        now = self.now()
        with self.pool.connection() as conn:
            r = self._locked(conn, req.request_id)
            if r is None:
                raise denied("request_not_found", "查無此請求。", 404)
            if r["state"] in ("settled", "released"):
                return {"state": r["state"], "settled_microusd": r["settled_microusd"], "duplicate": True}
            if req.outcome == "completed" and req.usage is not None and r["sent_at"] is not None:
                cost = self._settle(conn, now, r, req.usage, req.reason)
                return {"state": "settled", "settled_microusd": cost, "duplicate": False}
            never_sent = r["sent_at"] is None and req.outcome == "not_sent"
            connect_failed = req.outcome == "not_sent" and req.reason == "connect_failed"
            if r["state"] != "pending_review" and (never_sent or connect_failed):
                self._release(conn, now, r, req.reason)
                return {"state": "released", "settled_microusd": 0, "duplicate": False}
            if r["state"] != "pending_review":
                self._pend(conn, now, r, req.reason)
            return {"state": "pending_review", "settled_microusd": None, "duplicate": False}

    def sweep(self) -> dict:
        """回收中斷的請求。未核銷且票證過期＝確定未送出；其餘保留預留並轉待查。"""
        now = self.now()
        try:
            total = self.policy()[0].request.total_timeout_seconds
        except GatewayError:
            total = 600
        counts = {"released": 0, "pending_review": 0}
        with self.pool.connection() as conn:
            rows = conn.execute(
                "SELECT * FROM requests WHERE (state='reserved' AND ticket_expires_at < %s)"
                " OR (state IN ('redeemed','sending') AND redeemed_at < %s)"
                " ORDER BY request_id FOR UPDATE SKIP LOCKED LIMIT 200",
                (now - STALE_GRACE, now - timedelta(seconds=total) - STALE_GRACE),
            ).fetchall()
            for r in rows:
                if r["state"] == "reserved":
                    self._release(conn, now, r, "abandoned_before_redeem")
                    counts["released"] += 1
                else:
                    self._pend(conn, now, r, "abandoned_after_redeem")
                    counts["pending_review"] += 1
            conn.execute(
                "UPDATE requests SET idempotency_hash=NULL WHERE idempotency_hash IS NOT NULL AND created_at < %s",
                (now - timedelta(hours=48),),
            )
        return counts


def merge_soft(hard: Limits, soft: dict) -> dict:
    """軟性額度可為 0（完全禁止），因此以 dict 表示有效值。"""
    out = hard.model_dump()
    for k, v in soft.items():
        if v is not None:
            out[k] = min(out[k], v)
    return out
