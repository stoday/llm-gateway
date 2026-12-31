"""D：獨立監控。消費結算事件、比對 Google 端用量、對帳、定期回報與告警。只能要求收緊，不能解除停用。"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from zoneinfo import ZoneInfo

import httpx
from psycopg.types.json import Jsonb

from ..common import log
from ..common.money import day_and_month
from ..policy import PolicyError, PolicyStore, SecurityPolicy
from .budget import Denied, MonitoringBudget, bytes_cost, series_cost
from .reconcile import build
from .sources import GoogleConfig, GoogleSource, SourceError

MINUTE = timedelta(minutes=1)
LOOKBACK_MINUTES = 15
QUIET = timedelta(minutes=15)
RANK = {"low": 0, "high": 1, "critical": 2}


class ControlError(Exception):
    pass


class ControlClient:
    """D → C 的 mTLS 控制介面，僅定期回報與收緊。"""

    def __init__(self, url: str, ctx):
        self.http = httpx.Client(base_url=url, verify=ctx, timeout=5, trust_env=False)

    def _post(self, path: str, body: dict) -> dict:
        try:
            r = self.http.post(path, json=body)
            r.raise_for_status()
            return r.json()
        except (httpx.HTTPError, ValueError):
            raise ControlError from None

    def heartbeat(self, version, digest, detail) -> None:
        self._post(
            "/control/v1/heartbeat", {"policy_version": version, "policy_digest": digest, "detail": detail}
        )

    def alert(self, type_, severity, scope_type, scope_id, summary, suspend=False, revoke=False) -> dict:
        return self._post(
            "/control/v1/alerts",
            {
                "type": type_,
                "severity": severity,
                "scope_type": scope_type,
                "scope_id": scope_id,
                "summary": summary,
                "suspend": suspend,
                "revoke": revoke,
            },
        )


class Monitor:
    def __init__(
        self,
        pool,
        policies: PolicyStore,
        control: ControlClient,
        source: GoogleSource,
        webhook: str | None = None,
        now=None,
    ):
        self.pool, self.policies, self.control, self.source = pool, policies, control, source
        self.cfg: GoogleConfig = source.cfg
        self.webhook = webhook
        self.now = now or (lambda: datetime.now(UTC))
        self.budget = MonitoringBudget(pool, self.now)
        self.external_failures = 0
        self.billing_failures = 0
        self.excess_polls = 0
        self.external_status = "unverified"
        self.external_error: str | None = None
        self.billing_error: str | None = None
        self._registered: str | None = None

    # ---- 定期回報 ----
    def _policy(self) -> tuple[SecurityPolicy, str]:
        policy, digest = self.policies.current()
        if digest != self._registered:
            with self.pool.connection() as conn:
                conn.execute(
                    "INSERT INTO policy_versions VALUES (%s,%s,'monitor',%s) ON CONFLICT DO NOTHING",
                    (policy.version, digest, self.now()),
                )
            self._registered = digest
        return policy, digest

    def heartbeat(self) -> None:
        try:
            policy, digest = self._policy()
        except PolicyError as exc:
            log.event("monitor", "policy_rejected", code=exc.code)
            self.control.heartbeat(
                None, None, {"policy_error": exc.code, "budget_ok": False, "external_ok": False}
            )
            return
        now = self.now()
        with self.pool.connection() as conn:
            last = {
                r["kind"]: r["at"]
                for r in conn.execute(
                    "SELECT kind, max(finished_at) AS at FROM monitoring_jobs WHERE state='done'"
                    " AND finished_at > %s GROUP BY kind",
                    (now - timedelta(days=2),),
                ).fetchall()
            }
            lag = conn.execute(
                "SELECT min(created_at) AS at FROM outbox_events WHERE consumed_at IS NULL"
            ).fetchone()["at"]
        lag_seconds = (now - lag).total_seconds() if lag else 0.0
        if lag_seconds > policy.anomaly.event_lag_alert_seconds:
            self.control.alert(
                "monitor_event_lag", "high", "global", "*", "結算事件處理落後，請檢查監控服務。"
            )
        ext = last.get("external_usage")
        fresh = bool(ext and now - ext <= timedelta(seconds=policy.monitoring.external_freshness_seconds))
        self.control.heartbeat(
            policy.version,
            digest,
            {
                "budget_ok": self._essential_affordable(policy),
                "external_ok": fresh and self.external_status == "ok",
                "external_status": self.external_status if fresh or self.external_status != "ok" else "stale",
                "external_last_success": ext and ext.isoformat(),
                "billing_last_success": last.get("billing_reconcile")
                and last["billing_reconcile"].isoformat(),
                "event_lag_seconds": round(lag_seconds, 1),
                "google": self.cfg.public()
                | {"external_error": self.external_error, "billing_error": self.billing_error},
            },
        )

    def _essential_affordable(self, policy: SecurityPolicy) -> bool:
        m = policy.monitoring
        n = m.monitoring_series_per_read
        return self.budget.affordable(m, policy.timezone, series_cost(m, n), n)

    # ---- 逐筆事件 ----
    def consume_events(self, limit: int = 200) -> int:
        """處理完成才標記已消費；C 不可達時保留事件，延遲過久會使 C 拒絕新請求。"""
        policy, _ = self._policy()
        now = self.now()
        with self.pool.connection() as conn:
            events = conn.execute(
                "SELECT * FROM outbox_events WHERE consumed_at IS NULL ORDER BY created_at LIMIT %s"
                " FOR UPDATE SKIP LOCKED",
                (limit,),
            ).fetchall()
            verdicts = {
                pid: self._evaluate(conn, policy, pid, now) for pid in {e["project_id"] for e in events}
            }
            for e in events:
                spend, outcome = verdicts[e["project_id"]]
                conn.execute(
                    "INSERT INTO monitor_evaluations VALUES (%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING",
                    (e["event_id"], now, spend, self.external_status, outcome),
                )
                conn.execute(
                    "UPDATE outbox_events SET consumed_at=%s WHERE event_id=%s", (now, e["event_id"])
                )
        return len(events)

    def _evaluate(self, conn, policy: SecurityPolicy, project: str, now) -> tuple[int, str]:
        soft = conn.execute(
            "SELECT daily_microusd FROM project_settings WHERE project_id=%s ORDER BY version DESC LIMIT 1",
            (project,),
        ).fetchone()["daily_microusd"]
        hard = policy.project_hard(project).daily_microusd
        daily = hard if soft is None else min(hard, soft)
        spend = conn.execute(
            "SELECT coalesce(sum(coalesce(settled_microusd,reserved_microusd)),0)::bigint AS n FROM requests"
            " WHERE project_id=%s AND created_at > %s",
            (project, now - timedelta(minutes=5)),
        ).fetchone()["n"]
        day, _ = day_and_month(now, policy.timezone)
        used = conn.execute(
            "SELECT settled+reserved AS n FROM budget_counters WHERE scope_type='project' AND scope_id=%s"
            " AND period=%s",
            (project, day),
        ).fetchone()
        outcome = "ok"
        if used and used["n"] * 100 >= daily * policy.anomaly.daily_notify_pct:
            self.control.alert("daily_budget_notice", "low", "project", project, "專案今日用量已達通知門檻。")
            outcome = "notified"
        if spend and spend * 100 >= daily * policy.anomaly.five_minute_suspend_pct:
            self.control.alert(
                "spend_spike",
                "high",
                "project",
                project,
                "五分鐘內消費速度異常，已自動暫停專案。",
                suspend=True,
            )
            outcome = "suspended"
        return spend, outcome

    # ---- 外部用量 ----
    def poll_external(self) -> str:
        """每 60 秒一次，零流量也執行。回傳狀態供測試與日誌使用。"""
        policy, _ = self._policy()
        m, now = policy.monitoring, self.now()
        n = m.monitoring_series_per_read
        key = now.strftime("%Y-%m-%dT%H:%M")
        try:
            job = self.budget.reserve(
                m, policy.timezone, "external_usage", key, series_cost(m, n), n, essential=True
            )
        except Denied as exc:
            if exc.kind in ("budget", "units"):
                self.external_status = "budget_exhausted"
                self.control.alert(
                    "monitoring_budget_exhausted",
                    "critical",
                    "global",
                    "*",
                    "監控預算不足以執行必要外部檢查，已停止付費推論。",
                    suspend=True,
                )
            return f"skipped_{exc.kind}"
        end = now.replace(second=0, microsecond=0)
        start = end - LOOKBACK_MINUTES * MINUTE
        try:
            sample = self.source.request_counts(start, end, n)
        except SourceError as exc:
            self.budget.settle(
                job, "unknown" if exc.unknown else "failed", None if exc.unknown else 0, 0, exc.code
            )
            self.external_failures += 1
            self.external_status, self.external_error = "query_failed", exc.code
            if self.external_failures >= 2:
                self.control.alert(
                    "external_unverified",
                    "high",
                    "provider",
                    self.cfg.provider,
                    "外部用量未驗證：查詢連續失敗。",
                )
            return "query_failed"
        self.budget.settle(job, "done", series_cost(m, sample.series), sample.series)
        self.external_failures, self.external_error = 0, None
        self.external_status = "ok" if sample.complete else "incomplete"
        return self._compare(policy, start, end, sample, now)

    def _compare(self, policy, start, end, sample, now) -> str:
        skew = timedelta(seconds=policy.anomaly.clock_skew_seconds)
        provider = self.cfg.provider
        flagged = strict = 0
        run = longest = 0
        unmatched_total = False
        with self.pool.connection() as conn:
            sent = [
                r["sent_at"]
                for r in conn.execute(
                    "SELECT sent_at FROM requests WHERE provider=%s AND sent_at >= %s AND sent_at < %s",
                    (provider, start - skew, end + skew),
                ).fetchall()
            ]
            for i in range(LOOKBACK_MINUTES):
                w = start + i * MINUTE
                ext = sample.counts.get(w)
                own = sum(w <= t < w + MINUTE for t in sent)
                near = sum(w - skew <= t < w + MINUTE + skew for t in sent)
                extra = max(0, (ext or 0) - near)
                if ext is None:
                    status = "incomplete" if not sample.complete else "gateway_higher" if own else "no_sample"
                else:
                    status = "external_higher" if extra else "gateway_higher" if own > ext else "match"
                run = run + 1 if extra else 0
                longest = max(longest, run)
                flagged += extra
                strict += (ext or 0) > own
                unmatched_total |= bool(ext and near == 0)
                conn.execute(
                    "INSERT INTO external_usage VALUES (%s,%s,%s,%s,%s,%s,%s) ON CONFLICT (provider, window_start)"
                    " DO UPDATE SET external_count=excluded.external_count, gateway_count=excluded.gateway_count,"
                    " unexplained=excluded.unexplained, status=excluded.status, checked_at=excluded.checked_at",
                    (provider, w, ext, own, extra, status, now),
                )
        # 分散在多個時窗的小量盜用：整段合計超出代理送出次數
        aggregate = sum(sample.counts.get(start + i * MINUTE, 0) for i in range(LOOKBACK_MINUTES)) > len(sent)
        self.excess_polls = self.excess_polls + 1 if aggregate and strict >= 2 else 0
        if longest >= 2 or self.excess_polls >= 2:
            self.control.alert(
                "external_use",
                "critical",
                "provider",
                provider,
                "Google 端連續出現非 Gateway 送出的推論，已隔離供應商並啟動上游撤銷。",
                suspend=True,
                revoke=True,
            )
            return "isolated"
        if unmatched_total or flagged:
            self.control.alert(
                "external_use",
                "high",
                "provider",
                provider,
                "Google 端有推論紀錄，但 Gateway 沒有對應的送出紀錄。",
            )
            return "alerted"
        return "ok" if sample.complete else "incomplete"

    # ---- 帳務對照 ----
    def reconcile(self) -> str:
        """每分鐘檢查一次是否該執行；實際查詢受每小時一筆、位元組與金額上限約束。"""
        policy, _ = self._policy()
        m, now = policy.monitoring, self.now()
        with self.pool.connection() as conn:
            request = conn.execute(
                "SELECT * FROM reconcile_requests WHERE handled_at IS NULL ORDER BY created_at LIMIT 1"
            ).fetchone()
            recent = conn.execute(
                "SELECT count(*) AS n FROM monitoring_jobs WHERE kind='billing_reconcile' AND created_at > %s",
                (now - timedelta(minutes=60),),
            ).fetchone()["n"]
        if not (self.cfg.billing_view and self.cfg.billing_service_id):
            self.billing_error = "not_configured"  # 正式環境在啟動時即拒絕不完整的設定
            return self._finish_request(request, "not_configured")
        if recent >= m.bigquery_jobs_per_hour:
            return "skipped_rate"
        since = self._since(policy, now, request)
        try:
            estimate = self.source.estimate_bytes(since)
        except SourceError as exc:
            return self._billing_failed(exc.code)
        # BigQuery 隨選查詢最低以 10 MiB 計費
        units = max(estimate, 10 << 20)
        if units > m.bigquery_bytes_per_job:
            self.control.alert(
                "billing_query_too_large",
                "high",
                "provider",
                self.cfg.provider,
                "對帳查詢估計超過單筆上限，未執行。",
            )
            return self._finish_request(request, "skipped_bytes")
        cap = m.bigquery_bytes_per_job
        try:
            job = self.budget.reserve(
                m,
                policy.timezone,
                "billing_reconcile",
                now.strftime("%Y-%m-%dT%H:%M"),
                bytes_cost(m, cap),
                cap,
                essential=False,
            )
        except Denied as exc:
            return f"skipped_{exc.kind}"
        try:
            rows, billed = self.source.billing(since, cap, job)
        except SourceError as exc:
            self.budget.settle(job, "unknown", None, None, exc.code)
            return self._billing_failed(exc.code)
        self.budget.settle(job, "done", bytes_cost(m, billed), billed)
        self.billing_failures, self.billing_error = 0, None
        self._store(policy, since, now, rows)
        return self._finish_request(request, "done")

    def _finish_request(self, request, result: str) -> str:
        if request:
            with self.pool.connection() as conn:
                conn.execute(
                    "UPDATE reconcile_requests SET handled_at=%s, result=%s WHERE id=%s",
                    (self.now(), result, request["id"]),
                )
        return result

    def _since(self, policy, now, request) -> datetime:
        hour = now.replace(minute=0, second=0, microsecond=0)
        if request:
            return hour - timedelta(hours=request["lookback_hours"])
        local = now.astimezone(ZoneInfo(policy.timezone))
        if local.hour == 3:  # 每日一次重算當月與前一帳期，取代該時段的例行查詢
            first = local.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
            return (first - timedelta(days=1)).replace(day=1).astimezone(UTC)
        return hour - timedelta(hours=72)

    def _billing_failed(self, code: str) -> str:
        self.billing_failures += 1
        self.billing_error = code
        log.event("monitor", "billing_failed", code=code)
        if self.billing_failures >= 2:
            self.control.alert(
                "billing_unavailable",
                "high",
                "provider",
                self.cfg.provider,
                "帳務查詢連續失敗，對帳狀態未知。",
            )
        return "query_failed"

    def _store(self, policy, since, now, rows) -> None:
        with self.pool.connection() as conn:
            gateway = {
                r["hour"]: r["amount"]
                for r in conn.execute(
                    "SELECT date_trunc('hour', sent_at) AS hour, sum(settled_microusd)::bigint AS amount FROM requests"
                    " WHERE provider=%s AND state='settled' AND sent_at >= %s GROUP BY 1",
                    (self.cfg.provider, since),
                ).fetchall()
            }
            known = {
                s
                for r in conn.execute(
                    "SELECT sku_ids FROM prices WHERE provider=%s", (self.cfg.provider,)
                ).fetchall()
                for s in r["sku_ids"]
            }
            windows = build(
                policy.monitoring,
                now,
                gateway,
                rows,
                known,
                self.cfg.project_id,
                self.cfg.billing_service_id,
                self.cfg.fx_to_usd_micro,
            )
            for w in windows:
                key = (w.window_start, w.project_id, w.service_id, w.currency)
                prev = conn.execute(
                    "SELECT * FROM reconciliation WHERE window_start=%s AND billing_project=%s AND service_id=%s"
                    " AND currency=%s ORDER BY version DESC LIMIT 1",
                    key,
                ).fetchone()
                values = (w.gateway, w.external, w.net, w.credits, w.delta, w.status)
                if prev and values == (
                    prev["gateway_microusd"],
                    prev["external_microusd"],
                    prev["external_net_microusd"],
                    prev["credits_microusd"],
                    prev["delta_microusd"],
                    prev["status"],
                ):
                    continue  # 重跑且無變化：不新增版本
                conn.execute(
                    "INSERT INTO reconciliation (window_start,billing_project,service_id,currency,version,"
                    "gateway_microusd,external_microusd,external_net_microusd,credits_microusd,delta_microusd,status,"
                    "skus,unmapped_skus,source_export_time,checked_at)"
                    " VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                    (
                        *key,
                        prev["version"] + 1 if prev else 1,
                        *values,
                        Jsonb(w.skus),
                        w.unmapped,
                        w.export_time,
                        now,
                    ),
                )
        bad = [w for w in windows if w.status in ("external_higher", "external_only")]
        if bad:
            only = any(w.status == "external_only" for w in bad)
            self.control.alert(
                "billing_mismatch",
                "critical" if only else "high",
                "provider",
                self.cfg.provider,
                "Google 費用高於 Gateway 帳本，請查核是否有流量繞過 Gateway。",
            )
        if any(w.status in ("unverifiable", "unmapped_sku") for w in windows):
            self.control.alert(
                "billing_unverifiable",
                "low",
                "provider",
                self.cfg.provider,
                "部分對帳時窗無法驗證，請財務複核。",
            )

    # ---- 連線測試 ----
    def run_checks(self) -> int:
        """執行管理介面登記的連線測試；只處理最新一筆，逾時未處理的一併結案。"""
        with self.pool.connection() as conn:
            rows = conn.execute(
                "SELECT id FROM google_checks WHERE handled_at IS NULL ORDER BY created_at DESC"
            ).fetchall()
        if not rows:
            return 0
        steps = self.source.check(self.now() - timedelta(days=1))
        with self.pool.connection() as conn:
            conn.execute(
                "UPDATE google_checks SET handled_at=%s, result=%s WHERE id = ANY(%s)",
                (self.now(), Jsonb(steps), [r["id"] for r in rows]),
            )
        return len(rows)

    # ---- 通知 ----
    def notify(self) -> int:
        """同一事件 15 分鐘內只發一次一般通知；嚴重度升級立即再發。"""
        now, sent = self.now(), 0
        with self.pool.connection() as conn:
            rows = conn.execute(
                "SELECT * FROM incidents WHERE status='open' AND updated_at > %s ORDER BY created_at",
                (now - QUIET,),
            ).fetchall()
            for i in rows:
                prev = conn.execute(
                    "SELECT severity FROM notifications WHERE dedupe_key=%s AND created_at > %s"
                    " ORDER BY id DESC LIMIT 1",
                    (i["id"], now - QUIET),
                ).fetchone()
                if prev and RANK[prev["severity"]] >= RANK[i["severity"]]:
                    continue
                conn.execute(
                    "INSERT INTO notifications (dedupe_key,severity,summary,delivered,created_at)"
                    " VALUES (%s,%s,%s,%s,%s)",
                    (i["id"], i["severity"], i["summary"], self._deliver(i), now),
                )
                sent += 1
        return sent

    def _deliver(self, i: dict) -> bool:
        log.event(
            "monitor",
            "alert",
            incident=i["id"],
            type=i["type"],
            severity=i["severity"],
            scope=f"{i['scope_type']}:{i['scope_id']}",
            summary=i["summary"],
        )
        if not self.webhook:
            return True
        keys = ("id", "type", "severity", "scope_type", "scope_id", "summary")
        try:
            return httpx.post(
                self.webhook, json={k: i[k] for k in keys}, timeout=5, trust_env=False
            ).is_success
        except httpx.HTTPError:
            return False
