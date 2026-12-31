"""E：依已核准事件與金鑰清單撤銷上游金鑰，並以查詢確認失效。不能復原、建立或讀取金鑰。"""

from __future__ import annotations

import ssl
from datetime import UTC, datetime, timedelta

import httpx
from psycopg.types.json import Jsonb

from ..common import log
from ..policy import PolicyError, PolicyStore

MAX_CHECKS = 20


class RevokeUnknown(Exception):
    """無法確認結果；只能查詢，不可當成成功或失敗。"""


class RevokeRejected(Exception):
    pass


class ApiKeysClient:
    """Google API Keys API（REST）。"""

    def __init__(self, base_url: str, token_url: str, ca_file: str | None = None):
        self.base, self.token_url = base_url, token_url
        self.http = httpx.Client(
            verify=ssl.create_default_context(cafile=ca_file), timeout=10, trust_env=False
        )

    def _call(self, method: str, path: str) -> dict:
        try:
            t = self.http.get(self.token_url, headers={"Metadata-Flavor": "Google"})
            t.raise_for_status()
            r = self.http.request(
                method,
                f"{self.base}/v2/{path}",
                headers={"Authorization": f"Bearer {t.json()['access_token']}"},
            )
            if r.status_code in (400, 401, 403, 404):
                raise RevokeRejected(f"http_{r.status_code}")
            r.raise_for_status()
            return r.json()
        except (httpx.HTTPError, ValueError, KeyError):
            raise RevokeUnknown from None

    def delete(self, name: str) -> str:
        return self._call("DELETE", name).get("name", "")

    def is_deleted(self, name: str) -> bool:
        return bool(self._call("GET", name).get("deleteTime"))


class Breaker:
    def __init__(
        self, pool, policies: PolicyStore, client: ApiKeysClient, approved: dict[str, str], now=None
    ):
        """approved：受控發布的 {secret_id: 上游金鑰資源名稱}。"""
        self.pool, self.policies, self.client, self.approved = pool, policies, client, approved
        self.now = now or (lambda: datetime.now(UTC))

    def heartbeat(self) -> None:
        version = digest = None
        try:
            policy, digest = self.policies.current()
            version = policy.version
        except PolicyError as exc:
            log.event("breaker", "policy_rejected", code=exc.code)
        with self.pool.connection() as conn:
            conn.execute(
                "INSERT INTO heartbeats VALUES ('breaker',%s,%s,%s,%s) ON CONFLICT (component) DO UPDATE SET"
                " at=excluded.at, policy_version=excluded.policy_version, policy_digest=excluded.policy_digest,"
                " detail=excluded.detail",
                (self.now(), version, digest, Jsonb({"approved_keys": len(self.approved)})),
            )

    def _record(self, job: dict, state: str, detail: str, operation: str | None = None) -> None:
        now = self.now()
        with self.pool.connection() as conn:
            conn.execute(
                "UPDATE revocation_jobs SET state=%s, detail=%s, operation=coalesce(%s,operation),"
                " attempts=attempts+1, updated_at=%s WHERE id=%s",
                (state, detail, operation, now, job["id"]),
            )
            if state == "verified":
                conn.execute("UPDATE provider_secrets SET status='revoked' WHERE id=%s", (job["secret_id"],))
            if state != job["state"]:
                conn.execute(
                    "INSERT INTO incident_events (incident_id,actor,action,detail,created_at)"
                    " VALUES (%s,'breaker',%s,%s,%s)",
                    (job["incident_id"], f"revocation_{state}", detail, now),
                )
                conn.execute(
                    "INSERT INTO audit_log (at,actor,action,result,target,reason) VALUES (%s,'breaker',"
                    "'upstream_revocation',%s,%s,%s)",
                    (now, state, job["secret_id"], detail),
                )

    def run_once(self) -> int:
        with self.pool.connection() as conn:
            jobs = conn.execute(
                "SELECT j.*, i.status AS incident_status, s.external_key_name FROM revocation_jobs j"
                " JOIN incidents i ON i.id=j.incident_id JOIN provider_secrets s ON s.id=j.secret_id"
                " WHERE j.state='pending' OR (j.state IN ('revoking','unknown') AND j.updated_at < %s)"
                " ORDER BY j.created_at LIMIT 10",
                (self.now() - timedelta(seconds=2),),
            ).fetchall()
        for job in jobs:
            self._process(job)
        return len(jobs)

    def _process(self, job: dict) -> None:
        name = self.approved.get(job["secret_id"])
        if name is None or name != job["external_key_name"] or job["incident_status"] == "closed":
            self._record(job, "rejected", "金鑰不在核准的撤銷清單或事件已結案。")
            return
        try:
            if job["state"] == "pending":
                self._start(job, name)
            elif self.client.is_deleted(name):
                self._record(job, "verified", "已向 Google 確認金鑰失效。")
            elif job["attempts"] >= MAX_CHECKS:
                self._record(job, "failed", "逾時仍未確認失效，請由受信任管理端直接撤銷。")
            else:
                self._record(job, job["state"], job["detail"])
        except RevokeUnknown:
            failed = job["attempts"] >= MAX_CHECKS
            self._record(
                job,
                "failed" if failed else "unknown",
                "逾時仍未確認失效，請由受信任管理端直接撤銷。" if failed else "結果未知，正在查詢原操作。",
            )
        except RevokeRejected as exc:
            self._record(job, "failed", f"Google 拒絕撤銷（{exc}）。")

    def _start(self, job: dict, name: str) -> None:
        # 先持久化「已啟動」，程序中斷後只會查詢，不會重複送出
        self._record(job, "revoking", "已送出上游撤銷，等待確認。")
        job["state"] = "revoking"
        operation = self.client.delete(name)
        self._record(job, "revoking", "已送出上游撤銷，等待確認。", operation)
