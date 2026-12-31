"""管理面：金鑰、額度、覆核、停用、事件與唯讀快照。每個動作都在伺服器端查核角色與專案範圍。"""

from __future__ import annotations

import secrets
from datetime import datetime, timedelta

import psycopg
from psycopg.types.json import Jsonb

from ..common.db import new_id
from ..common.errors import GatewayError
from ..common.money import day_and_month, next_day_start
from .identity import Identity, Session, forbidden
from .service import (
    KEY_LIMIT_FIELDS,
    QUOTA_FIELDS,
    AuthorizationService,
    Usage,
    audit,
    current_settings,
    digest_secret,
    monitor_problem,
    open_incident,
    soft_limits,
    suspend,
)


def bad(code, message, param=None):
    return GatewayError(400, code, message, param)


def conflict(message="資料已被更新，請重新載入後再試。", code="version_conflict"):
    return GatewayError(409, code, message)


def missing(message="查無資料。"):
    return GatewayError(404, "not_found", message)


def plain(row: dict | None) -> dict | None:
    if row is None:
        return None
    return {k: v.isoformat() if isinstance(v, datetime) else v for k, v in row.items()}


class ControlService:
    def __init__(self, authz: AuthorizationService, identity: Identity):
        self.authz = authz
        self.identity = identity
        self.pool = authz.pool
        self.now = authz.now

    def audited(self, actor: str, action: str, fn, **ctx):
        """執行動作；拒絕結果另以獨立交易留痕。"""
        try:
            return fn()
        except GatewayError as exc:
            with self.pool.connection() as conn:
                audit(conn, self.now(), actor, action, "denied", **({"reason": exc.code} | ctx))
            raise

    # ---- 虛擬金鑰 ----
    def issue_key(self, s: Session, project_id, owner, days, allowed_aliases=None, daily=None, hourly=None):
        s.require("project_admin", project=project_id)
        if not 1 <= days <= 365:
            raise bad("invalid_expiry", "有效天數須為 1 至 365。", "days")
        if not owner.strip():
            raise bad("invalid_owner", "必須填寫擁有者。", "owner")
        limits = {"hourly_microusd": hourly, "daily_microusd": daily}
        policy, _ = self.authz.policy()
        self._hard_check(policy.credential_limits.model_dump(), limits, KEY_LIMIT_FIELDS)
        now = self.now()
        with self.pool.connection() as conn:
            settings = current_settings(conn, project_id)
            if settings is None:
                raise missing("查無專案。")
            if allowed_aliases is not None and not set(allowed_aliases) <= set(settings["allowed_aliases"]):
                raise bad("alias_not_allowed", "只能選擇專案已獲准的模型別名。", "allowed_aliases")
            return self._insert_key(
                conn,
                s,
                now,
                project_id,
                owner,
                now + timedelta(days=days),
                allowed_aliases,
                limits,
                None,
            )

    @staticmethod
    def _insert_key(conn, s, now, project_id, owner, expires, aliases, limits, rotated_from) -> dict:
        public_id = f"vk_{secrets.token_hex(8)}"
        secret = secrets.token_hex(32)
        conn.execute(
            "INSERT INTO credentials (public_id,digest,project_id,owner,allowed_aliases,hourly_microusd,"
            "daily_microusd,created_by,created_at,expires_at,rotated_from)"
            " VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
            (
                public_id,
                digest_secret(secret),
                project_id,
                owner,
                aliases,
                *(limits[f] for f in KEY_LIMIT_FIELDS),
                s.username,
                now,
                expires,
                rotated_from,
            ),
        )
        audit(
            conn,
            now,
            s.username,
            "key_rotated" if rotated_from else "key_issued",
            "ok",
            project_id=project_id,
            target=public_id,
            after={"owner": owner, "expires_at": expires.isoformat(), "rotated_from": rotated_from} | limits,
        )
        return {
            "public_id": public_id,
            "virtual_key": f"{public_id}_{secret}",
            "expires_at": expires.isoformat(),
        }

    def _key(self, conn, s: Session, public_id: str, *roles) -> dict:
        row = conn.execute("SELECT * FROM credentials WHERE public_id=%s FOR UPDATE", (public_id,)).fetchone()
        if row is None or not s.can_see(row["project_id"]):
            raise missing("查無此虛擬金鑰。")
        s.require(*roles, project=row["project_id"])
        return row

    def rotate_key(self, s: Session, public_id: str, overlap_hours: int):
        if not 0 <= overlap_hours <= 72:
            raise bad("invalid_overlap", "重疊時間須為 0 至 72 小時。")
        now = self.now()
        with self.pool.connection() as conn:
            old = self._key(conn, s, public_id, "project_admin")
            if old["revoked_at"] or old["expires_at"] <= now:
                raise conflict("此虛擬金鑰已失效，請重新核發。", "key_inactive")
            fresh = self._insert_key(
                conn,
                s,
                now,
                old["project_id"],
                old["owner"],
                now + (old["expires_at"] - old["created_at"]),
                old["allowed_aliases"],
                {f: old[f] for f in KEY_LIMIT_FIELDS},
                public_id,
            )
            cutoff = min(old["expires_at"], now + timedelta(hours=overlap_hours))
            conn.execute("UPDATE credentials SET expires_at=%s WHERE public_id=%s", (cutoff, public_id))
            return fresh | {"old_expires_at": cutoff.isoformat()}

    def set_key_limits(self, s: Session, public_id: str, limits: dict, base_version: int, reason: str):
        """調整單把虛擬金鑰的額度，立即生效；不得超過簽署政策的硬上限。"""
        self._need_reason(reason)
        policy, _ = self.authz.policy()
        hard = policy.credential_limits.model_dump()
        self._hard_check(hard, limits, KEY_LIMIT_FIELDS)
        now = self.now()
        with self.pool.connection() as conn:
            old = self._key(conn, s, public_id, "project_admin")
            if old["revoked_at"] or old["expires_at"] <= now:
                raise conflict("此虛擬金鑰已失效，無法調整額度。", "key_inactive")
            if old["limits_version"] != base_version:
                raise conflict()
            before = {f: old[f] for f in KEY_LIMIT_FIELDS}
            if self._raises(hard, before, limits, KEY_LIMIT_FIELDS):
                self._need_external(conn)
            conn.execute(
                "UPDATE credentials SET hourly_microusd=%s, daily_microusd=%s, limits_version=limits_version+1"
                " WHERE public_id=%s",
                (*(limits[f] for f in KEY_LIMIT_FIELDS), public_id),
            )
            audit(
                conn,
                now,
                s.username,
                "key_limits",
                "applied",
                project_id=old["project_id"],
                target=public_id,
                reason=reason,
                before=before,
                after=limits,
                policy_version=policy.version,
            )
        return {"public_id": public_id, "limits_version": base_version + 1} | limits

    def revoke_key(self, s: Session, public_id: str, reason: str):
        self._need_reason(reason)
        now = self.now()
        with self.pool.connection() as conn:
            row = self._key(conn, s, public_id, "project_admin", "operator")
            if row["revoked_at"] is None:
                conn.execute("UPDATE credentials SET revoked_at=%s WHERE public_id=%s", (now, public_id))
                audit(
                    conn,
                    now,
                    s.username,
                    "key_revoked",
                    "ok",
                    project_id=row["project_id"],
                    target=public_id,
                    reason=reason,
                )
        return {"public_id": public_id, "status": "revoked"}

    @staticmethod
    def _need_reason(reason: str) -> None:
        if len(reason.strip()) < 4:
            raise bad("reason_required", "請填寫至少 4 個字的理由。", "reason")

    # ---- 變更與雙人覆核 ----
    @staticmethod
    def _hard_check(hard: dict, payload: dict, fields) -> None:
        for f in fields:
            v = payload.get(f)
            if v is None:
                continue
            if type(v) is not int or v < 0:
                raise bad("invalid_value", "額度須為非負整數。", f)
            if v > hard[f]:
                raise bad("hard_limit_exceeded", f"超出硬性上限 {hard[f]}，變更已拒絕。", f)

    @staticmethod
    def _raises(hard: dict, old: dict, payload: dict, fields) -> bool:
        def eff(d, f):
            return hard[f] if d.get(f) is None else min(hard[f], d[f])

        return any(eff(payload, f) > eff(old, f) for f in fields)

    @staticmethod
    def _adds_models(old: dict, payload: dict) -> bool:
        return not set(payload["allowed_aliases"]) <= set(old["allowed_aliases"])

    def _need_external(self, conn) -> None:
        if not self._external_verified(conn):
            raise conflict("外部用量未驗證，暫時禁止調升額度。", "external_unverified")

    def _external_verified(self, conn) -> bool:
        hb = conn.execute("SELECT detail FROM heartbeats WHERE component='monitor'").fetchone()
        return bool(hb and hb["detail"].get("external_ok"))

    def propose(
        self, s: Session, kind: str, payload: dict, base_version: str, reason: str, idem: str
    ) -> dict:
        self._need_reason(reason)
        if not 8 <= len(idem) <= 128:
            raise bad("idempotency_required", "缺少冪等識別碼。")
        handler = {
            "quota": self._propose_quota,
            "alias_switch": self._propose_alias,
            "lift_suspension": self._propose_lift,
            "resolve_pending": self._propose_resolve,
            "activate_secret": self._propose_secret,
        }.get(kind)
        if handler is None:
            raise bad("unknown_change", "不支援的變更類型。")
        policy, _ = self.authz.policy()
        now = self.now()
        try:
            with self.pool.connection() as conn:
                prior = conn.execute(
                    "SELECT * FROM change_requests WHERE requester=%s AND idempotency_key=%s",
                    (s.username, idem),
                ).fetchone()
                if prior:
                    if prior["kind"] != kind or prior["payload"] != payload:
                        raise conflict("冪等識別碼已用於其他變更。", "idempotency_conflict")
                    return plain(prior)
                project_id, before, immediate, notes = handler(conn, s, policy, payload, base_version)
                row = conn.execute(
                    "INSERT INTO change_requests (id,idempotency_key,kind,project_id,payload,before,base_version,"
                    "reason,requester,status,created_at) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING *",
                    (
                        new_id("chg"),
                        idem,
                        kind,
                        project_id,
                        Jsonb(payload),
                        Jsonb(before),
                        base_version,
                        reason,
                        s.username,
                        "approved" if immediate else "pending",
                        now,
                    ),
                ).fetchone()
                if immediate:
                    self._apply_quota(conn, s.username, now, payload, base_version)
                audit(
                    conn,
                    now,
                    s.username,
                    f"change_{kind}",
                    "applied" if immediate else "proposed",
                    project_id=project_id,
                    target=row["id"],
                    reason=reason,
                    before=before,
                    after=payload,
                    policy_version=policy.version,
                )
                return plain(row) | {"notes": notes}
        except psycopg.errors.UniqueViolation:
            raise conflict() from None

    def _propose_quota(self, conn, s, policy, payload, base):
        if set(payload) != {"project_id", "allowed_aliases", *QUOTA_FIELDS}:
            raise bad("invalid_change", "變更欄位不完整。")
        pid = payload["project_id"]
        s.require("project_admin", "operator", project=pid)
        old = current_settings(conn, pid)
        if old is None:
            raise missing("查無專案。")
        hard = policy.project_hard(pid).model_dump()
        self._hard_check(hard, payload, QUOTA_FIELDS)
        if str(old["version"]) != base:
            raise conflict()
        known = {r["alias"] for r in conn.execute("SELECT alias FROM active_aliases")}
        if not isinstance(payload["allowed_aliases"], list) or not set(
            payload["allowed_aliases"]
        ) <= known | set(old["allowed_aliases"]):
            raise bad("unknown_alias", "包含未登錄的模型別名。", "allowed_aliases")
        before = soft_limits(old) | {"allowed_aliases": old["allowed_aliases"]}
        # 額度在硬上限內可由專案管理者直接調整；只有增加可用模型需要第二人核准
        raises, adds = self._raises(hard, old, payload, QUOTA_FIELDS), self._adds_models(old, payload)
        if raises or adds:
            s.require("project_admin", project=pid)
        if raises:
            self._need_external(conn)
        notes = []
        day, _ = day_and_month(self.now(), policy.timezone)
        used = conn.execute(
            "SELECT settled+reserved AS used FROM budget_counters WHERE scope_type='project' AND scope_id=%s"
            " AND period=%s",
            (pid, day),
        ).fetchone()
        if used and payload["daily_microusd"] is not None and payload["daily_microusd"] < used["used"]:
            notes.append("新的每日額度低於今日已用加預留，將立即阻擋新請求。")
        hourly = payload["hourly_microusd"]
        if hourly is not None and hourly < self.authz.spent_last_hour(conn, "project", pid, self.now()):
            notes.append("新的每小時額度低於近 60 分鐘已用加預留，將立即阻擋新請求。")
        if adds:
            notes.append("增加可用模型需要第二人核准，核准前整筆變更都不會生效。")
        return pid, before, not adds, notes

    def _apply_quota(self, conn, actor, now, payload, base) -> None:
        old = current_settings(conn, payload["project_id"])
        if str(old["version"]) != base:
            raise conflict()
        conn.execute(
            "INSERT INTO project_settings (project_id,version,allowed_aliases,hourly_microusd,daily_microusd,"
            "monthly_microusd,requests_per_minute,concurrency,updated_by,updated_at)"
            " VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
            (
                payload["project_id"],
                old["version"] + 1,
                payload["allowed_aliases"],
                # 升級前送出的申請沒有每小時欄位，沿用現值
                *(payload.get(f, old[f]) for f in QUOTA_FIELDS),
                actor,
                now,
            ),
        )

    def _propose_alias(self, conn, s, policy, payload, base):
        s.require("operator", "project_admin", everything=True)
        if set(payload) != {"alias", "version"}:
            raise bad("invalid_change", "變更欄位不完整。")
        cur = conn.execute(
            "SELECT version FROM active_aliases WHERE alias=%s", (payload["alias"],)
        ).fetchone()
        if cur is None:
            raise missing("查無別名。")
        if str(cur["version"]) != base:
            raise conflict()
        impact = self._alias_impact(conn, policy, payload["alias"], payload["version"])
        return None, impact, False, []

    def _alias_impact(self, conn, policy, alias, version) -> dict:
        def load(v):
            return conn.execute(
                "SELECT a.*, p.endpoint_id, p.adapter_type, p.verification, r.input_microusd_per_m,"
                " r.output_microusd_per_m, r.effective_at FROM model_aliases a JOIN provider_profiles p ON"
                " p.provider=a.provider AND p.version=a.profile_version JOIN prices r ON r.version=a.price_version"
                " WHERE a.alias=%s AND a.version=%s",
                (alias, v),
            ).fetchone()

        cur = conn.execute("SELECT version FROM active_aliases WHERE alias=%s", (alias,)).fetchone()
        new, old = load(version), load(cur["version"])
        if new is None:
            raise missing("查無別名版本。")
        if not self.authz.route_usable(new, policy, self.now()):
            raise bad("route_not_approved", "目標版本未通過驗證或不在硬性白名單內。", "version")
        projects = [
            r["project_id"]
            for r in conn.execute(
                "SELECT DISTINCT ON (project_id) project_id, allowed_aliases FROM project_settings"
                " ORDER BY project_id, version DESC"
            ).fetchall()
            if alias in r["allowed_aliases"]
        ]
        keys = "version provider model_id max_output input_microusd_per_m output_microusd_per_m".split()
        return {"current": {k: old[k] for k in keys}, "next": {k: new[k] for k in keys}, "projects": projects}

    def _propose_lift(self, conn, s, policy, payload, base):
        s.require("operator", "project_admin")
        row = conn.execute(
            "SELECT * FROM suspensions WHERE id=%s AND lifted_at IS NULL", (payload.get("suspension_id"),)
        ).fetchone()
        if row is None or set(payload) != {"suspension_id"}:
            raise missing("查無有效的停用紀錄。")
        pid = self._suspension_project(conn, row)
        if pid is None:
            s.require("operator", "project_admin", everything=True)
        elif not s.can_see(pid):
            raise missing("查無有效的停用紀錄。")
        before = {k: row[k] for k in ("scope_type", "scope_id", "source", "reason")}
        return pid, before, False, []

    @staticmethod
    def _suspension_project(conn, row) -> str | None:
        if row["scope_type"] == "project":
            return row["scope_id"]
        if row["scope_type"] == "credential":
            return conn.execute(
                "SELECT project_id FROM credentials WHERE public_id=%s", (row["scope_id"],)
            ).fetchone()["project_id"]
        return None

    def _propose_resolve(self, conn, s, policy, payload, base):
        s.require("operator")
        if set(payload) != {"request_id", "usage"}:
            raise bad("invalid_change", "變更欄位不完整。")
        self._usage(payload["usage"])
        r = conn.execute("SELECT * FROM requests WHERE request_id=%s", (payload["request_id"],)).fetchone()
        if r is None or not s.can_see(r["project_id"]):
            raise missing("查無此請求。")
        if r["state"] != "pending_review":
            raise conflict("此請求不在待查狀態。", "not_pending")
        return r["project_id"], {"state": r["state"], "reserved_microusd": r["reserved_microusd"]}, False, []

    @staticmethod
    def _usage(raw) -> Usage:
        try:
            return Usage.model_validate(raw)
        except ValueError:
            raise bad("invalid_usage", "用量欄位格式錯誤。", "usage") from None

    def _propose_secret(self, conn, s, policy, payload, base):
        s.require("operator", everything=True)
        row = conn.execute(
            "SELECT * FROM provider_secrets WHERE id=%s", (payload.get("secret_id"),)
        ).fetchone()
        if row is None or set(payload) != {"secret_id"}:
            raise missing("查無上游金鑰版本。")
        if row["status"] not in ("staged", "retired"):
            raise conflict("此版本已啟用或已撤銷，無法切換。", "secret_state")
        cur = conn.execute(
            "SELECT id, version FROM provider_secrets WHERE provider=%s AND status='active'",
            (row["provider"],),
        ).fetchone()
        return None, {"active": cur, "next": {"id": row["id"], "version": row["version"]}}, False, []

    def review(self, s: Session, change_id: str, approve: bool, note: str) -> dict:
        s.require("reviewer")
        policy, digest = self.authz.policy()
        now = self.now()
        outcome: GatewayError | None = None
        with self.pool.connection() as conn:
            c = conn.execute("SELECT * FROM change_requests WHERE id=%s FOR UPDATE", (change_id,)).fetchone()
            if c is None or not s.can_see(c["project_id"]):
                raise missing("查無此變更申請。")
            if c["requester"] == s.username:
                raise forbidden("申請者不可覆核自己的變更。", "self_review")
            if c["status"] != "pending":
                raise conflict("此申請已處理。", "already_reviewed")
            status = "rejected"
            if approve:
                try:
                    with conn.transaction():
                        self._apply(conn, c, policy, digest, now, s.username)
                    status = "approved"
                except GatewayError as exc:
                    if exc.code != "version_conflict":
                        raise
                    status, outcome = "conflict", exc
            row = conn.execute(
                "UPDATE change_requests SET status=%s, reviewer=%s, review_note=%s, reviewed_at=%s WHERE id=%s"
                " RETURNING *",
                (status, s.username, note, now, change_id),
            ).fetchone()
            audit(
                conn,
                now,
                s.username,
                f"review_{c['kind']}",
                status,
                project_id=c["project_id"],
                target=change_id,
                reason=note,
                before=c["before"],
                after=c["payload"],
                policy_version=policy.version,
            )
        if outcome:
            raise outcome
        return plain(row)

    def _apply(self, conn, c, policy, digest, now, reviewer) -> None:
        p, kind = c["payload"], c["kind"]
        if kind == "quota":
            self._hard_check(policy.project_hard(p["project_id"]).model_dump(), p, QUOTA_FIELDS)
            self._need_external(conn)
            self._apply_quota(conn, c["requester"], now, p, c["base_version"])
        elif kind == "alias_switch":
            cur = conn.execute(
                "SELECT version FROM active_aliases WHERE alias=%s FOR UPDATE", (p["alias"],)
            ).fetchone()
            if str(cur["version"]) != c["base_version"]:
                raise conflict()
            self._alias_impact(conn, policy, p["alias"], p["version"])
            conn.execute(
                "UPDATE active_aliases SET version=%s, activated_by=%s, activated_at=%s WHERE alias=%s",
                (p["version"], reviewer, now, p["alias"]),
            )
        elif kind == "lift_suspension":
            self._apply_lift(conn, p["suspension_id"], policy, digest, now, reviewer)
        elif kind == "resolve_pending":
            r = self.authz._locked(conn, p["request_id"])
            if r["state"] != "pending_review":
                raise conflict()
            self.authz._settle(conn, now, r, self._usage(p["usage"]), "resolved_by_review")
        elif kind == "activate_secret":
            row = conn.execute(
                "SELECT * FROM provider_secrets WHERE id=%s FOR UPDATE", (p["secret_id"],)
            ).fetchone()
            if row["status"] not in ("staged", "retired"):
                raise conflict()
            conn.execute(
                "UPDATE provider_secrets SET status='retired' WHERE provider=%s AND status='active'",
                (row["provider"],),
            )
            conn.execute("UPDATE provider_secrets SET status='active' WHERE id=%s", (row["id"],))

    def _apply_lift(self, conn, suspension_id, policy, digest, now, reviewer) -> None:
        row = conn.execute("SELECT * FROM suspensions WHERE id=%s FOR UPDATE", (suspension_id,)).fetchone()
        if row["lifted_at"]:
            raise conflict()
        hb = conn.execute("SELECT detail FROM heartbeats WHERE component='monitor'").fetchone()
        if monitor_problem(conn, now, policy, digest) or not hb["detail"].get("budget_ok"):
            raise conflict("監控尚未恢復正常，不可解除停用。", "monitor_not_ready")
        if row["scope_type"] in ("global", "provider") and not hb["detail"].get("external_ok"):
            raise conflict("外部用量尚未驗證，不可解除停用。", "external_unverified")
        if row["incident_id"]:
            leaked = conn.execute(
                "SELECT 1 FROM revocation_jobs WHERE incident_id=%s AND state<>'verified'",
                (row["incident_id"],),
            ).fetchone()
            if leaked:
                raise conflict("外洩憑證尚未確認失效，不可解除停用。", "revocation_incomplete")
        conn.execute(
            "UPDATE suspensions SET lifted_at=%s, lifted_by=%s WHERE id=%s", (now, reviewer, suspension_id)
        )

    # ---- 止損 ----
    def emergency_suspend(self, s: Session, scope_type: str, scope_id: str, reason: str) -> dict:
        self._need_reason(reason)
        s.require("operator")
        now = self.now()
        with self.pool.connection() as conn:
            table = {
                "project": ("projects", "id"),
                "credential": ("credentials", "public_id"),
                "model": ("active_aliases", "alias"),
            }
            project = None
            if scope_type in table:
                t, col = table[scope_type]
                row = conn.execute(f"SELECT * FROM {t} WHERE {col}=%s", (scope_id,)).fetchone()  # noqa: S608
                if row is None:
                    raise missing("查無停用目標。")
                project = {"project": scope_id, "credential": row.get("project_id")}.get(scope_type)
            elif scope_type == "provider":
                if not conn.execute(
                    "SELECT 1 FROM provider_profiles WHERE provider=%s LIMIT 1", (scope_id,)
                ).fetchone():
                    raise missing("查無供應商。")
            elif scope_type != "global" or scope_id != "*":
                raise bad("invalid_scope", "停用範圍錯誤。")
            if project:
                s.require("operator", project=project)
            else:
                s.require("operator", everything=True)
            inc = open_incident(
                conn, now, "manual_suspension", "high", scope_type, scope_id, f"手動停用：{reason}"
            )
            suspend(conn, now, scope_type, scope_id, "operator", reason, inc)
            audit(
                conn,
                now,
                s.username,
                "suspend",
                "ok",
                project_id=project,
                target=f"{scope_type}:{scope_id}",
                reason=reason,
            )
        return {"scope_type": scope_type, "scope_id": scope_id, "incident_id": inc, "local": "blocked"}

    def revoke_upstream(self, s: Session, secret_id: str, reason: str, code: str) -> dict:
        """建立 E 的撤銷工作並立即停用供應商路由。重送同一目標不會重複建立。"""
        self._need_reason(reason)
        s.require("operator", everything=True)
        now = self.now()
        with self.pool.connection() as conn:
            row = conn.execute("SELECT * FROM provider_secrets WHERE id=%s", (secret_id,)).fetchone()
            if row is None:
                raise missing("查無上游金鑰版本。")
            if row["status"] == "staged":
                raise conflict("尚未啟用的版本請直接棄用。", "secret_state")
            self.identity.step_up(conn, s, code)
            inc = open_incident(
                conn,
                now,
                "upstream_revocation",
                "critical",
                "provider",
                row["provider"],
                f"撤銷上游金鑰：{reason}",
            )
            if row["status"] == "active":
                suspend(conn, now, "provider", row["provider"], "operator", reason, inc)
            job = self._queue_revocation(conn, now, inc, secret_id, s.username)
            audit(conn, now, s.username, "revoke_upstream", "queued", target=secret_id, reason=reason)
        return {"incident_id": inc, "job": job}

    @staticmethod
    def _queue_revocation(conn, now, incident_id, secret_id, actor) -> dict:
        conn.execute(
            "INSERT INTO revocation_jobs (id,incident_id,secret_id,requested_by,created_at,updated_at)"
            " VALUES (%s,%s,%s,%s,%s,%s) ON CONFLICT (incident_id,secret_id) DO UPDATE"
            " SET state='pending', updated_at=excluded.updated_at WHERE revocation_jobs.state='failed'"
            " OR (revocation_jobs.state='rejected' AND excluded.requested_by <> 'monitor')",
            (new_id("rev"), incident_id, secret_id, actor, now, now),
        )
        return plain(
            conn.execute(
                "SELECT id,state,detail FROM revocation_jobs WHERE incident_id=%s AND secret_id=%s",
                (incident_id, secret_id),
            ).fetchone()
        )

    def incident_action(self, s: Session, incident_id: str, action: str, note: str) -> dict:
        s.require("operator")
        now = self.now()
        with self.pool.connection() as conn:
            inc = conn.execute("SELECT * FROM incidents WHERE id=%s FOR UPDATE", (incident_id,)).fetchone()
            if inc is None or not s.can_see(self._incident_project(conn, inc)):
                raise missing("查無此事件。")
            if inc["status"] == "closed":
                raise conflict("事件已結案。", "incident_closed")
            if action == "claim":
                conn.execute(
                    "UPDATE incidents SET status='claimed', owner=%s, updated_at=%s WHERE id=%s",
                    (s.username, now, incident_id),
                )
            elif action == "close":
                self._need_reason(note)
                busy = conn.execute(
                    "SELECT 1 FROM suspensions WHERE incident_id=%s AND lifted_at IS NULL UNION ALL"
                    " SELECT 1 FROM revocation_jobs WHERE incident_id=%s AND state NOT IN ('verified','rejected')",
                    (incident_id, incident_id),
                ).fetchone()
                if busy:
                    raise conflict("仍有停用或撤銷作業未完成，不可結案。", "incident_active")
                conn.execute(
                    "UPDATE incidents SET status='closed', updated_at=%s WHERE id=%s", (now, incident_id)
                )
            elif action != "comment":
                raise bad("unknown_action", "不支援的操作。")
            conn.execute(
                "INSERT INTO incident_events (incident_id,actor,action,detail,created_at) VALUES (%s,%s,%s,%s,%s)",
                (incident_id, s.username, action, note, now),
            )
            audit(conn, now, s.username, f"incident_{action}", "ok", target=incident_id, reason=note)
        return {"id": incident_id, "action": action}

    @staticmethod
    def _incident_project(conn, inc) -> str | None:
        if inc["scope_type"] == "project":
            return inc["scope_id"]
        if inc["scope_type"] == "credential":
            row = conn.execute(
                "SELECT project_id FROM credentials WHERE public_id=%s", (inc["scope_id"],)
            ).fetchone()
            return row and row["project_id"]
        return None

    def request_reconcile(self, s: Session, lookback_hours: int) -> dict:
        """只登記需求；是否執行仍由 D 依監控預算與每小時一次的上限決定。"""
        s.require("operator", everything=True)
        if not 1 <= lookback_hours <= 1500:
            raise bad("invalid_value", "回補時數須為 1 至 1500。")
        now = self.now()
        with self.pool.connection() as conn:
            rid = new_id("rec")
            conn.execute(
                "INSERT INTO reconcile_requests (id,requested_by,lookback_hours,created_at) VALUES (%s,%s,%s,%s)",
                (rid, s.username, lookback_hours, now),
            )
            audit(conn, now, s.username, "reconcile_requested", "ok", target=rid)
        return {"id": rid, "status": "queued"}

    def request_google_check(self, s: Session) -> dict:
        """只登記需求；C 沒有 Google 權限，由 D 執行。"""
        s.require("operator", everything=True)
        now = self.now()
        with self.pool.connection() as conn:
            conn.execute("SELECT pg_advisory_xact_lock(727003)")
            if conn.execute(
                "SELECT 1 FROM google_checks WHERE created_at > %s", (now - timedelta(seconds=30),)
            ).fetchone():
                raise GatewayError(429, "check_too_soon", "30 秒內只能測試一次，請稍後再試。")
            cid = new_id("gck")
            conn.execute(
                "INSERT INTO google_checks (id,requested_by,created_at) VALUES (%s,%s,%s)",
                (cid, s.username, now),
            )
            audit(conn, now, s.username, "google_check", "ok", target=cid)
        return {"id": cid, "status": "queued"}

    # ---- 上游金鑰匯入（僅密文） ----
    def import_secret(self, s: Session, body: dict) -> dict:
        s.require("operator", everything=True)
        policy, _ = self.authz.policy()
        if body["environment"] != policy.environment:
            raise bad("environment_mismatch", "環境不符。")
        now = self.now()
        try:
            with self.pool.connection() as conn:
                conn.execute(
                    "INSERT INTO provider_secrets (id,provider,endpoint_id,version,environment,ciphertext,nonce,tag,"
                    "wrapped_dek,kms_key,external_key_name,status,created_by,created_at)"
                    " VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,'staged',%s,%s)",
                    (
                        body["id"],
                        body["provider"],
                        body["endpoint_id"],
                        body["version"],
                        body["environment"],
                        *(bytes.fromhex(body[k]) for k in ("ciphertext", "nonce", "tag", "wrapped_dek")),
                        body["kms_key"],
                        body["external_key_name"],
                        s.username,
                        now,
                    ),
                )
                audit(conn, now, s.username, "secret_imported", "ok", target=body["id"])
        except psycopg.errors.UniqueViolation:
            raise conflict("此上游金鑰版本已存在。") from None
        except ValueError:
            raise bad("invalid_material", "密文格式錯誤。") from None
        return {"id": body["id"], "status": "staged"}

    # ---- D 的控制介面（只能收緊） ----
    def heartbeat(self, component: str, version: int | None, digest: str | None, detail: dict) -> dict:
        now = self.now()
        with self.pool.connection() as conn:
            conn.execute(
                "INSERT INTO heartbeats VALUES (%s,%s,%s,%s,%s) ON CONFLICT (component) DO UPDATE SET"
                " at=excluded.at, policy_version=excluded.policy_version, policy_digest=excluded.policy_digest,"
                " detail=excluded.detail",
                (component, now, version, digest, Jsonb(detail)),
            )
        return {"ok": True}

    def monitor_alert(self, body: dict) -> dict:
        policy, _ = self.authz.policy()
        now = self.now()
        with self.pool.connection() as conn:
            inc = open_incident(
                conn,
                now,
                body["type"],
                body["severity"],
                body["scope_type"],
                body["scope_id"],
                body["summary"],
            )
            new = False
            if body["suspend"]:
                new = suspend(
                    conn, now, body["scope_type"], body["scope_id"], body["type"], body["summary"], inc
                )
            jobs = []
            if (
                body["revoke"]
                and policy.anomaly.auto_revoke_on_external_use
                and body["scope_type"] == "provider"
            ):
                rows = conn.execute(
                    "SELECT id FROM provider_secrets WHERE provider=%s AND status='active'",
                    (body["scope_id"],),
                ).fetchall()
                jobs = [self._queue_revocation(conn, now, inc, r["id"], "monitor") for r in rows]
            if new or jobs:
                audit(
                    conn,
                    now,
                    "monitor",
                    "auto_suspend",
                    "ok",
                    target=f"{body['scope_type']}:{body['scope_id']}",
                    reason=body["type"],
                )
        return {"incident_id": inc, "jobs": jobs}

    # ---- 唯讀快照 ----
    def _visible(self, s: Session, project: str | None) -> list[str] | None:
        """None 代表全部專案。"""
        if project:
            if not s.can_see(project):
                raise missing("查無專案。")
            return [project]
        return None if s.all_projects else sorted(s.projects)

    def overview(self, s: Session, project: str | None, alias: str | None, hours: int) -> dict:
        policy, digest = None, None
        problem = None
        try:
            policy, digest = self.authz.policy()
        except GatewayError as exc:
            problem = exc.code
        now = self.now()
        tz = policy.timezone if policy else "Asia/Taipei"
        day, month = day_and_month(now, tz)
        scope = self._visible(s, project)
        hours = min(max(hours, 1), 72)
        args = {"scope": scope, "alias": alias, "day": day, "since": now - timedelta(hours=hours)}
        where = (
            " (%(scope)s::text[] IS NULL OR project_id = ANY(%(scope)s))"
            " AND (%(alias)s::text IS NULL OR alias=%(alias)s)"
        )
        with self.pool.connection() as conn:
            if policy and not problem:
                problem = monitor_problem(conn, now, policy, digest)
            sus = [plain(r) for r in self._suspensions(conn, scope)]
            global_stop = conn.execute(
                "SELECT 1 FROM suspensions WHERE lifted_at IS NULL AND scope_type='global'"
            ).fetchone()
            totals = conn.execute(
                "SELECT coalesce(sum(settled_microusd),0)::bigint AS settled,"  # noqa: S608 - where 為固定字串
                " coalesce(sum(reserved_microusd) FILTER (WHERE state IN ('reserved','redeemed','sending')),0)::bigint"
                " AS reserved, coalesce(sum(reserved_microusd) FILTER (WHERE state='pending_review'),0)::bigint"
                " AS pending, count(*) AS requests FROM requests WHERE day=%(day)s AND" + where,
                args,
            ).fetchone()
            denied_count = conn.execute(
                "SELECT count(*) AS n FROM audit_log WHERE action='authorize' AND result='denied' AND at >= %s"
                " AND (%s::text[] IS NULL OR project_id = ANY(%s))",
                (next_day_start(now, tz) - timedelta(days=1), scope, scope),
            ).fetchone()["n"]
            trend = conn.execute(
                "SELECT date_trunc('hour', created_at) AS hour,"  # noqa: S608 - where 為固定字串
                " sum(coalesce(settled_microusd,reserved_microusd))::bigint AS amount, count(*) AS requests"
                " FROM requests WHERE created_at >= %(since)s AND" + where + " GROUP BY 1 ORDER BY 1",
                args,
            ).fetchall()
            remaining = None
            if policy and not alias:
                caps = []
                if scope is None:
                    c = self._counter(conn, "global", "*", day)
                    caps.append(policy.global_limits.daily_microusd - c)
                for pid in scope or []:
                    lim = self.authz.effective_limits(conn, policy, "project", pid)
                    caps.append(max(0, lim["daily_microusd"] - self._counter(conn, "project", pid, day)))
                remaining = max(0, sum(caps))
            incidents = [i for i in self._incidents(conn, scope, 20) if i["status"] != "closed"]
            hb = conn.execute("SELECT * FROM heartbeats WHERE component='monitor'").fetchone()
            if hb:
                hb["detail"].pop("google", None)  # GCP 設定只在系統頁提供給全域帳號
        return {
            "as_of": now.isoformat(),
            "timezone": tz,
            "currency": "USD",
            "day": day,
            "scope": "global" if scope is None else scope,
            "paid_requests_allowed": problem is None and not global_stop,
            "problem": problem or ("global_suspended" if global_stop else None),
            "totals": totals | {"remaining": remaining, "denied": denied_count},
            "trend": [plain(t) for t in trend],
            "trend_hours": hours,
            "suspensions": sus,
            "incidents": incidents,
            "monitor": plain(hb),
        }

    @staticmethod
    def _counter(conn, st, sid, period) -> int:
        r = conn.execute(
            "SELECT settled+reserved AS n FROM budget_counters WHERE scope_type=%s AND scope_id=%s AND period=%s",
            (st, sid, period),
        ).fetchone()
        return r["n"] if r else 0

    @staticmethod
    def _suspensions(conn, scope):
        return conn.execute(
            "SELECT s.* FROM suspensions s LEFT JOIN credentials c ON s.scope_type='credential' AND"
            " c.public_id=s.scope_id WHERE lifted_at IS NULL AND (%s::text[] IS NULL OR s.scope_type IN"
            " ('global','provider','model') OR (s.scope_type='project' AND s.scope_id=ANY(%s))"
            " OR c.project_id=ANY(%s)) ORDER BY s.created_at DESC",
            (scope, scope, scope),
        ).fetchall()

    @staticmethod
    def _incidents(conn, scope, limit):
        rows = conn.execute(
            "SELECT i.* FROM incidents i LEFT JOIN credentials c ON i.scope_type='credential' AND"
            " c.public_id=i.scope_id WHERE (%s::text[] IS NULL OR (i.scope_type='project' AND"
            " i.scope_id=ANY(%s)) OR c.project_id=ANY(%s))"
            " ORDER BY (i.status='closed'), array_position(ARRAY['critical','high','low'], i.severity),"
            " i.updated_at DESC LIMIT %s",
            (scope, scope, scope, limit),
        ).fetchall()
        return [plain(r) for r in rows]

    def incidents(self, s: Session) -> dict:
        scope = self._visible(s, None)
        with self.pool.connection() as conn:
            items = self._incidents(conn, scope, 200)
            ids = [i["id"] for i in items]
            events = conn.execute(
                "SELECT * FROM incident_events WHERE incident_id = ANY(%s) ORDER BY id", (ids,)
            ).fetchall()
            jobs = conn.execute(
                "SELECT j.*, k.provider, k.version FROM revocation_jobs j JOIN provider_secrets k ON"
                " k.id=j.secret_id WHERE incident_id = ANY(%s) ORDER BY j.created_at",
                (ids,),
            ).fetchall()
            sus = [plain(r) for r in self._suspensions(conn, scope)]
        for i in items:
            i["events"] = [plain(e) for e in events if e["incident_id"] == i["id"]]
            i["jobs"] = [plain(j) for j in jobs if j["incident_id"] == i["id"]]
            i["suspensions"] = [x for x in sus if x["incident_id"] == i["id"]]
        return {"as_of": self.now().isoformat(), "incidents": items, "suspensions": sus}

    def projects(self, s: Session) -> dict:
        policy, _ = self.authz.policy()
        now = self.now()
        day, month = day_and_month(now, policy.timezone)
        scope = self._visible(s, None)
        with self.pool.connection() as conn:
            rows = conn.execute(
                "SELECT * FROM projects WHERE %s::text[] IS NULL OR id=ANY(%s) ORDER BY id", (scope, scope)
            ).fetchall()
            out = []
            for p in rows:
                st = current_settings(conn, p["id"])
                if st is None:
                    continue
                out.append(
                    {
                        "id": p["id"],
                        "name": p["name"],
                        "settings": plain(st),
                        "hard": policy.project_hard(p["id"]).model_dump(),
                        "effective": self.authz.effective_limits(conn, policy, "project", p["id"]),
                        "used_hour": self.authz.spent_last_hour(conn, "project", p["id"], now),
                        "used_today": self._counter(conn, "project", p["id"], day),
                        "used_month": self._counter(conn, "project", p["id"], month),
                    }
                )
            aliases = conn.execute(
                "SELECT a.*, (x.version IS NOT NULL) AS active, p.endpoint_id, p.adapter_type, p.adapter_version,"
                " p.verification, r.input_microusd_per_m, r.output_microusd_per_m, r.effective_at"
                " FROM model_aliases a LEFT JOIN active_aliases x USING (alias, version)"
                " JOIN provider_profiles p ON p.provider=a.provider AND p.version=a.profile_version"
                " JOIN prices r ON r.version=a.price_version ORDER BY a.alias, a.version DESC"
            ).fetchall()
            visible = set().union(*(p["settings"]["allowed_aliases"] for p in out)) if out else set()
        items = []
        for a in aliases:
            if scope is not None and a["alias"] not in visible:
                continue
            items.append(plain(a) | {"usable": self.authz.route_usable(a, policy, now)})
        return {"as_of": now.isoformat(), "projects": out, "aliases": items, "policy_version": policy.version}

    def keys(self, s: Session, project=None, owner=None, status=None) -> dict:
        scope = self._visible(s, project)
        now = self.now()
        with self.pool.connection() as conn:
            rows = conn.execute(
                "SELECT c.public_id, c.project_id, c.owner, c.allowed_aliases, c.created_at, c.expires_at,"
                " c.revoked_at, c.last_used_at, c.rotated_from, c.hourly_microusd, c.daily_microusd,"
                " c.limits_version, coalesce((SELECT sum(coalesce(settled_microusd,"
                " reserved_microusd)) FROM requests r WHERE r.credential_id=c.public_id),0)::bigint AS spent,"
                " EXISTS (SELECT 1 FROM suspensions x WHERE x.scope_type='credential' AND x.scope_id=c.public_id"
                " AND x.lifted_at IS NULL) AS suspended FROM credentials c"
                " WHERE (%s::text[] IS NULL OR project_id=ANY(%s)) AND (%s::text IS NULL OR"
                " position(lower(%s) in lower(owner))>0) ORDER BY c.created_at DESC LIMIT 500",
                (scope, scope, owner, owner),
            ).fetchall()
        out = []
        for r in rows:
            state = (
                "revoked"
                if r["revoked_at"]
                else "expired"
                if r["expires_at"] <= now
                else "suspended"
                if r["suspended"]
                else "active"
            )
            if status in (None, state):
                out.append(plain(r) | {"status": state})
        try:
            limits = self.authz.policy()[0].credential_limits.model_dump()
            hard = {f: limits[f] for f in KEY_LIMIT_FIELDS}
        except GatewayError:  # 政策失效時仍須能列出並撤銷金鑰
            hard = None
        return {"as_of": now.isoformat(), "keys": out, "hard": hard}

    def costs(self, s: Session) -> dict:
        s.require("observer", "operator", "project_admin", "reviewer", everything=True)
        now = self.now()
        policy, _ = self.authz.policy()
        day, month = day_and_month(now, policy.timezone)
        with self.pool.connection() as conn:
            model = {
                name: conn.execute(
                    "SELECT coalesce(sum(settled),0)::bigint AS settled, coalesce(sum(reserved),0)::bigint AS"
                    " reserved FROM budget_counters WHERE scope_type='global' AND period=%s",
                    (p,),
                ).fetchone()
                for name, p in (("day", day), ("month", month))
            }
            budget = {
                name: conn.execute("SELECT * FROM monitoring_budget WHERE period=%s", (p,)).fetchone()
                for name, p in (("day", day), ("month", month))
            }
            recon = conn.execute(
                "SELECT DISTINCT ON (window_start,billing_project,service_id,currency) * FROM reconciliation"
                " ORDER BY window_start DESC, billing_project, service_id, currency, version DESC LIMIT 72"
            ).fetchall()
            pending = conn.execute(
                "SELECT request_id, project_id, alias, reserved_microusd, reason, created_at FROM requests"
                " WHERE state='pending_review' ORDER BY created_at LIMIT 100"
            ).fetchall()
            jobs = conn.execute("SELECT * FROM monitoring_jobs ORDER BY created_at DESC LIMIT 20").fetchall()
            external = conn.execute(
                "SELECT * FROM external_usage ORDER BY window_start DESC LIMIT 15"
            ).fetchall()
        m = policy.monitoring
        return {
            "as_of": now.isoformat(),
            "model": model,
            "monitoring": budget,
            "monitoring_limits": {
                "day": m.daily_microusd,
                "month": m.monthly_microusd,
                "reserve_pct": m.essential_reserve_pct,
                "series": m.monitoring_series_per_month,
                "bytes": m.bigquery_bytes_per_month,
            },
            "reconciliation": [plain(r) for r in recon],
            "pending": [plain(r) for r in pending],
            "jobs": [plain(r) for r in jobs],
            "external": [plain(r) for r in external],
        }

    def system(self, s: Session) -> dict:
        now = self.now()
        policy = digest = error = None
        try:
            policy, digest = self.authz.policy()
        except GatewayError as exc:
            error = exc.code
        with self.pool.connection() as conn:
            hb = conn.execute("SELECT * FROM heartbeats ORDER BY component").fetchall()
            secrets_ = conn.execute(
                "SELECT id, provider, version, status, kms_key, created_at FROM provider_secrets"
                " ORDER BY provider, version DESC"
            ).fetchall()
            profiles = conn.execute(
                "SELECT * FROM provider_profiles ORDER BY provider, version DESC"
            ).fetchall()
            history = conn.execute(
                "SELECT * FROM policy_versions ORDER BY first_seen_at DESC LIMIT 20"
            ).fetchall()
            check = conn.execute("SELECT * FROM google_checks ORDER BY created_at DESC LIMIT 1").fetchone()
            exported = conn.execute("SELECT max(source_export_time) AS at FROM reconciliation").fetchone()[
                "at"
            ]
        # GCP 專案與帳單來源只給全域範圍的帳號查看
        google = None
        for h in hb:
            settings = h["detail"].pop("google", None)
            if settings and s.all_projects:
                keys = ("external_status", "external_last_success", "billing_last_success")
                google = settings | {k: h["detail"].get(k) for k in keys}
                google |= {"billing_export_time": exported and exported.isoformat(), "check": plain(check)}
        return {
            "as_of": now.isoformat(),
            "policy": policy and policy.model_dump(mode="json"),
            "policy_digest": digest,
            "policy_error": error,
            "heartbeats": [plain(h) | {"age_seconds": round((now - h["at"]).total_seconds(), 1)} for h in hb],
            "secrets": [plain(x) for x in secrets_] if s.all_projects else [],
            "google": google,
            "profiles": [plain(p) for p in profiles],
            "policy_history": [plain(h) for h in history],
        }

    def changes(self, s: Session) -> dict:
        scope = self._visible(s, None)
        with self.pool.connection() as conn:
            rows = conn.execute(
                "SELECT * FROM change_requests WHERE %s::text[] IS NULL OR project_id=ANY(%s)"
                " ORDER BY (status<>'pending'), created_at DESC LIMIT 200",
                (scope, scope),
            ).fetchall()
        return {"as_of": self.now().isoformat(), "changes": [plain(r) for r in rows]}

    def audit_entries(self, s: Session, project=None, target=None, since=None, until=None) -> dict:
        scope = self._visible(s, project)
        with self.pool.connection() as conn:
            rows = conn.execute(
                "SELECT * FROM audit_log WHERE (%s::text[] IS NULL OR project_id=ANY(%s))"
                " AND (%s::text IS NULL OR target=%s OR request_id=%s)"
                " AND (%s::timestamptz IS NULL OR at>=%s) AND (%s::timestamptz IS NULL OR at<=%s)"
                " ORDER BY id DESC LIMIT 200",
                (scope, scope, target, target, target, since, since, until, until),
            ).fetchall()
        return {"as_of": self.now().isoformat(), "entries": [plain(r) for r in rows]}
