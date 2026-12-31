"""獨立監控、對帳、監控預算與斷路（T08、T09、T14、T16、T26、T27、T28、T32 的服務層）。"""

from collections import Counter
from dataclasses import asdict, replace
from datetime import timedelta
from decimal import Decimal as D

import pytest
from conftest import BASE, role_dsn

from llm_gateway.breaker.service import Breaker, RevokeRejected, RevokeUnknown
from llm_gateway.common.db import pool
from llm_gateway.common.errors import GatewayError
from llm_gateway.monitor.budget import Denied, MonitoringBudget
from llm_gateway.monitor.reconcile import build, classify
from llm_gateway.monitor.service import ControlError, Monitor
from llm_gateway.monitor.sources import BillingRow, GoogleConfig, SourceError, UsageSample
from llm_gateway.policy import SecurityPolicy

MIN = timedelta(minutes=1)
HOUR = timedelta(hours=1)
USD = 1_000_000


class Control:
    """直接呼叫 C 的服務層；down=True 模擬 C 不可達。"""

    def __init__(self, env):
        self.env, self.down, self.alerts = env, False, []

    def heartbeat(self, v, d, detail):
        if self.down:
            raise ControlError
        self.env.ctl.heartbeat("monitor", v, d, detail)

    def alert(self, type_, severity, scope_type, scope_id, summary, suspend=False, revoke=False):
        if self.down:
            raise ControlError
        self.alerts.append(type_)
        return self.env.ctl.monitor_alert(
            {
                "type": type_,
                "severity": severity,
                "scope_type": scope_type,
                "scope_id": scope_id,
                "summary": summary,
                "suspend": suspend,
                "revoke": revoke,
            }
        )


class Source:
    cfg = GoogleConfig("gemini", "proj", "", "", "", "v", "SVC", "q", (), {"USD": USD, "TWD": 31_000})

    def __init__(self):
        self.counts, self.complete, self.error = {}, True, None
        self.rows, self.bytes, self.calls = [], 5 << 20, Counter()

    def request_counts(self, start, end, n):
        self.calls["monitoring"] += 1
        if self.error:
            raise self.error
        return UsageSample({k: v for k, v in self.counts.items() if start <= k < end}, 2, self.complete)

    def check(self, since):
        self.calls["check"] += 1
        return [{"step": "identity", "ok": True, "code": None}]

    def estimate_bytes(self, since):
        self.calls["dry"] += 1
        return self.bytes

    def billing(self, since, cap, job):
        self.calls["bigquery"] += 1
        self.since = since
        if self.error:
            raise self.error
        return [r for r in self.rows if r.window_start >= since], max(self.bytes, 10 << 20)


@pytest.fixture
def mon(env):
    p = pool(role_dsn(env.dsn, "gw_monitor"), 4)
    m = Monitor(p, env.new_store(), Control(env), Source(), now=lambda: env.t)
    env.monitor = m
    yield m
    p.close()


def step(env, seconds=61):
    env.t += timedelta(seconds=seconds)


def suspended(env):
    return {
        (r["scope_type"], r["source"]) for r in env.sql("SELECT * FROM suspensions WHERE lifted_at IS NULL")
    }


# ---- 逐筆事件 ----
def test_t14_every_outcome_evaluated_once(env, mon):
    key = env.key()
    a, b, c = env.sent(key), env.sent(key), env.request(key)
    env.settle(a)
    env.settle(a)
    env.settle(b, "unknown", "cancelled")
    env.svc.authorize(c)
    env.settle(c, "not_sent", "worker_start_failed")
    assert mon.consume_events() == 3
    assert mon.consume_events() == 0
    assert env.sql("SELECT count(*) n FROM monitor_evaluations")[0]["n"] == 3


def test_spend_spike_suspends_only_that_project(env, mon):
    env.sql("UPDATE project_settings SET daily_microusd=12000 WHERE project_id='research'")
    key = env.key()
    env.settle(env.sent(key), c=1000)
    mon.consume_events()
    assert suspended(env) == set()
    env.settle(env.sent(key), c=1000)  # 約 5000／12000 超過 30%
    mon.consume_events()
    assert suspended(env) == {("project", "spend_spike")}
    with pytest.raises(GatewayError):
        env.svc.authorize(env.request(key))
    env.svc.authorize(env.request(env.key("support")))


def test_unreachable_control_keeps_event_and_eventually_blocks(env, mon):
    env.sql("UPDATE project_settings SET daily_microusd=8000 WHERE project_id='research'")
    env.settle(env.sent(env.key()), c=1000)
    mon.control.down = True
    with pytest.raises(ControlError):
        mon.consume_events()
    assert env.sql("SELECT count(*) n FROM outbox_events WHERE consumed_at IS NULL")[0]["n"] == 1
    env.tick(61)
    with pytest.raises(GatewayError) as e:
        env.svc.authorize(env.request(env.key("support")))
    assert e.value.code == "monitor_lagging"
    mon.control.down = False
    mon.heartbeat()
    assert "monitor_event_lag" in mon.control.alerts
    mon.consume_events()
    assert ("project", "spend_spike") in suspended(env)


# ---- 外部用量 ----
def minute(env, ago):
    return env.t.replace(second=0, microsecond=0) - ago * MIN


def test_t09_external_use_alert_then_isolate_and_revoke(env, mon):
    mon.source.counts = {minute(env, 3): 1}
    assert mon.poll_external() == "alerted"
    assert suspended(env) == set()
    step(env)
    mon.source.counts = {minute(env, 3): 2, minute(env, 2): 2}
    assert mon.poll_external() == "isolated"
    assert suspended(env) == {("provider", "external_use")}
    jobs = env.sql("SELECT * FROM revocation_jobs")
    assert [(j["secret_id"], j["requested_by"]) for j in jobs] == [("gemini-v1", "monitor")]
    step(env)
    mon.poll_external()
    assert len(env.sql("SELECT * FROM revocation_jobs")) == 1


def test_matching_traffic_with_clock_skew_is_quiet(env, mon):
    key = env.key()
    env.sent(key)
    env.t += 30 * timedelta(seconds=1)  # 跨分鐘邊界
    env.sent(key)
    base = minute(env, 0)
    step(env, 120)
    mon.source.counts = {base: 2}
    assert mon.poll_external() == "ok"
    assert mon.control.alerts == []


def test_hidden_use_beside_real_traffic_is_found(env, mon):
    """盜用混在正常流量中：單一時窗有容忍，合計超出仍會隔離。"""
    key = env.key()
    counts = {}
    for _ in range(4):
        env.sent(key)
        counts[minute(env, 0)] = 2
        env.tick(60)
    env.t += MIN
    mon.source.counts = counts
    assert mon.poll_external() == "ok"
    step(env)
    assert mon.poll_external() == "isolated"


def test_t16_missing_and_late_data_never_revokes(env, mon):
    key = env.key()
    env.settle(env.sent(key))
    sent = minute(env, 0)
    step(env, 90)
    assert mon.poll_external() == "ok"
    row = env.sql("SELECT * FROM external_usage WHERE window_start=%s", sent)[0]
    assert (row["status"], row["external_count"]) == ("gateway_higher", None)
    mon.source.counts = {sent: 1}
    step(env)
    mon.poll_external()
    assert env.sql("SELECT status FROM external_usage WHERE window_start=%s", sent)[0]["status"] == "match"
    assert suspended(env) == set() and mon.control.alerts == []


def test_query_failure_vs_no_sample(env, mon):
    mon.poll_external()
    mon.heartbeat()
    hb = "SELECT detail FROM heartbeats WHERE component='monitor'"
    assert env.sql(hb)[0]["detail"]["external_ok"]
    assert env.sql("SELECT DISTINCT status FROM external_usage")[0]["status"] == "no_sample"
    mon.source.error = SourceError("monitoring_unavailable", unknown=True)
    for _ in range(2):
        step(env)
        assert mon.poll_external() == "query_failed"
    assert mon.control.alerts == ["external_unverified"]
    mon.heartbeat()
    assert not env.sql(hb)[0]["detail"]["external_ok"]
    b = env.sql("SELECT * FROM monitoring_budget WHERE period='2026-12'")[0]
    assert b["reserved"] == 2 * 5  # 結果未知保留預留


def test_incomplete_page_is_not_ok(env, mon):
    mon.source.complete = False
    assert mon.poll_external() == "incomplete"
    mon.heartbeat()
    assert not env.sql("SELECT detail FROM heartbeats")[0]["detail"]["external_ok"]


def test_t27_schedule_once_across_restart(env, mon):
    assert mon.poll_external() == "ok"
    assert mon.poll_external() == "skipped_duplicate"
    second = Monitor(mon.pool, env.new_store(), mon.control, mon.source, now=lambda: env.t)
    env.t += timedelta(seconds=40)  # 換到下一分鐘，但仍在 60 秒內
    assert second.poll_external() == "skipped_rate"
    assert mon.source.calls["monitoring"] == 1
    env.t += timedelta(minutes=30)  # 停機後不補發
    second.poll_external()
    assert mon.source.calls["monitoring"] == 2


# ---- 監控預算 ----
def policy_with(env, **m):
    env.bump(monitoring=env.policy_data["monitoring"] | m)
    env.beat()
    return SecurityPolicy.model_validate(env.policy_data).monitoring


TZ = "Asia/Taipei"


def test_t26_reserved_share(env, mon):
    """月上限 10、已用 7.90、預留 0.05：一般 0.10 拒絕，必要 0.01 放行。"""
    m = policy_with(env, daily_microusd=100 * USD)
    env.sql("INSERT INTO monitoring_budget VALUES ('2026-12', 7900000, 50000, 0, 0)")
    b = MonitoringBudget(mon.pool, lambda: env.t)
    with pytest.raises(Denied) as e:
        b.reserve(m, TZ, "billing_reconcile", "w", 100_000, 1, essential=False)
    assert e.value.kind == "budget"
    b.reserve(m, TZ, "external_usage", "w", 10_000, 1, essential=True)
    b.reserve(m, TZ, "billing_reconcile", "w2", 40_000, 1, essential=False)  # 恰為 8.00


def test_daily_cap_first_and_month_rollover(env, mon):
    m = policy_with(env, daily_microusd=100, essential_reserve_pct=20)
    b = MonitoringBudget(mon.pool, lambda: env.t)
    j = b.reserve(m, TZ, "external_usage", "a", 90, 1, essential=True)
    step(env)
    with pytest.raises(Denied):
        b.reserve(m, TZ, "external_usage", "b", 20, 1, essential=True)
    env.t = env.t.replace(day=31, hour=16, minute=5)  # 台北已是 2027-01-01
    b2 = MonitoringBudget(mon.pool, lambda: env.t)
    b2.reserve(m, TZ, "external_usage", "c", 90, 1, essential=True)
    rows = {r["period"]: r["reserved"] for r in env.sql("SELECT * FROM monitoring_budget")}
    assert rows["2026-12"] == 90 and rows["2027-01"] == 90
    b2.settle(j, "done", 10, 1)
    b2.settle(j, "done", 10, 1)
    row = env.sql("SELECT * FROM monitoring_budget WHERE period='2026-12'")[0]
    assert (row["settled"], row["reserved"]) == (10, 0)


def test_unit_caps(env, mon):
    m = policy_with(env, monitoring_series_per_month=15)
    b = MonitoringBudget(mon.pool, lambda: env.t)
    b.reserve(m, TZ, "external_usage", "a", 1, 10, essential=True)
    step(env)
    with pytest.raises(Denied) as e:
        b.reserve(m, TZ, "external_usage", "b", 1, 10, essential=True)
    assert e.value.kind == "units"


def test_t28_exhausted_budget_stops_inference(env, mon):
    policy_with(env, daily_microusd=4)
    key = env.key()
    assert mon.poll_external() == "skipped_budget"
    assert mon.source.calls["monitoring"] == 0
    assert suspended(env) == {("global", "monitoring_budget_exhausted")}
    with pytest.raises(GatewayError) as e:
        env.svc.authorize(env.request(key))
    assert e.value.code == "service_suspended"
    mon.heartbeat()
    op, rv = env.user("operator", "operator"), env.user("reviewer", "reviewer")
    sid = env.sql("SELECT id FROM suspensions")[0]["id"]
    c = env.ctl.propose(op, "lift_suspension", {"suspension_id": sid}, "-", "額度已重置", "idem-000001")
    with pytest.raises(GatewayError) as e:
        env.ctl.review(rv, c["id"], True, "")
    assert e.value.code == "monitor_not_ready"
    # 撤銷不受監控預算影響
    env.ctl.monitor_alert(
        {"type": "external_use", "severity": "critical", "scope_type": "provider", "scope_id": "gemini"}
        | {"summary": "x", "suspend": True, "revoke": True}
    )
    assert env.sql("SELECT count(*) n FROM revocation_jobs")[0]["n"] == 1
    policy_with(env, daily_microusd=500_000)
    step(env)
    assert mon.poll_external() == "ok"
    mon.heartbeat()
    env.ctl.review(rv, c["id"], True, "")


# ---- 對帳 ----
def row(start, sku="SKU-IN", cost="1", credits="0", currency="USD", project="proj"):
    return BillingRow(start, project, "SVC", sku, currency, D(cost), D(credits), start + 5 * HOUR)


def monitoring_policy(env):
    return SecurityPolicy.model_validate(env.policy_data).monitoring


@pytest.mark.parametrize(
    "g,c,age,want",
    [
        (10, "10.20", 30, "match"),
        (10, "80", 30, "external_higher"),
        (0, "12", 30, "external_only"),
        (10, "3", 30, "external_lower"),
        (10, None, 2, "pending"),
        (10, None, 30, "unverifiable"),
        (0, None, 30, "no_usage"),
        (100, "105", 30, "match"),
        (100, "105.01", 30, "external_higher"),
    ],
)
def test_t08_table(env, g, c, age, want):
    ext = None if c is None else int(D(c) * USD)
    assert classify(monitoring_policy(env), g * USD, ext, timedelta(hours=age)) == want


def test_build_credits_currency_shift_and_unmapped(env):
    m = monitoring_policy(env)
    h = BASE.replace(minute=0, second=0) - 48 * HOUR

    def run(gateway, rows):
        out = build(m, BASE, gateway, rows, {"SKU-IN", "SKU-OUT"}, "proj", "SVC", {"USD": USD, "TWD": 31_000})
        return {w.window_start: w for w in out}

    w = run({h: 10 * USD}, [row(h, cost="6", credits="-2"), row(h, "SKU-OUT", "4", "-1")])[h]
    assert (w.external, w.credits, w.net, w.status) == (10 * USD, -3 * USD, 7 * USD, "match")
    w = run({h: 10 * USD}, [row(h, cost="322.58", currency="TWD")])[h]
    assert w.status == "match" and w.currency == "USD"
    assert run({h: 10 * USD}, [row(h, cost="10", currency="XXX")])[h].status == "unverifiable"
    assert run({h: 10 * USD}, [row(h, "NEW", "10")])[h].status == "unmapped_sku"
    # 跨時窗串流：Gateway 記在 h，Google 記在 h+1
    out = run({h: 10 * USD}, [row(h + HOUR, cost="10")])
    assert out[h + HOUR].status == "adjacent_shift"
    assert run({}, [row(h, cost="50", project="other")]) == {}


def test_reconcile_versions_late_rows_and_alerts(env, mon):
    h = BASE.replace(minute=0, second=0) - 30 * HOUR
    env.sql("INSERT INTO monitoring_budget VALUES ('2026-12',0,0,0,0)")
    mon.source.rows = [row(h, cost="12")]
    assert mon.reconcile() == "done"
    assert mon.control.alerts == ["billing_mismatch"]
    assert env.sql("SELECT severity FROM incidents")[0]["severity"] == "critical"
    assert suspended(env) == set()  # 單次帳務差異不自動停用
    assert mon.reconcile() == "skipped_rate"
    step(env, 3601)
    mon.reconcile()
    assert len(env.sql("SELECT * FROM reconciliation")) == 1
    mon.source.rows.append(row(h, "SKU-OUT", "3"))
    step(env, 3601)
    mon.reconcile()
    rows = env.sql("SELECT version, external_microusd FROM reconciliation ORDER BY version")
    assert [tuple(r.values()) for r in rows] == [(1, 12 * USD), (2, 15 * USD)]


def test_reconcile_limits_manual_and_daily_recompute(env, mon):
    mon.source.bytes = (128 << 20) + 1
    assert mon.reconcile() == "skipped_bytes" and mon.source.calls["bigquery"] == 0
    mon.source.bytes = 1
    env.ctl.request_reconcile(env.user("operator", "operator"), 200)
    assert mon.reconcile() == "done"
    assert env.t - mon.source.since > timedelta(hours=199)
    env.ctl.request_reconcile(env.user("operator", "operator"), 200)
    assert mon.reconcile() == "skipped_rate"  # 手動重跑仍受限
    env.t = env.t.replace(hour=19, minute=30)  # 台北 03:30
    assert mon.source.calls["bigquery"] == 1
    env.sql("UPDATE reconcile_requests SET handled_at=now()")
    assert mon.reconcile() == "done"
    assert mon.source.since.astimezone(env.t.tzinfo).strftime("%Y-%m-%d %H") == "2026-10-31 16"


def test_billing_failure_keeps_reservation(env, mon):
    mon.source.error = SourceError("billing_unavailable", unknown=True)
    assert mon.reconcile() == "query_failed"
    step(env, 3601)
    assert mon.reconcile() == "query_failed"
    assert mon.control.alerts == ["billing_unavailable"]
    b = env.sql("SELECT * FROM monitoring_budget WHERE period='2026-12'")[0]
    assert b["reserved"] > 0 and b["bigquery_bytes"] == 2 * (128 << 20)
    assert env.sql("SELECT * FROM reconciliation") == []


def test_notifications_dedupe_and_escalate(env, mon):
    def alert(sev):
        mon.control.alert("x", sev, "global", "*", "測試")

    alert("low")
    assert mon.notify() == 1
    alert("low")
    assert mon.notify() == 0
    alert("critical")
    assert mon.notify() == 1
    alert("low")
    assert mon.notify() == 0
    step(env, 901)
    alert("low")
    assert mon.notify() == 1


# ---- 斷路 ----
class Keys:
    def __init__(self):
        self.deletes, self.dead, self.fail, self.stuck = [], set(), None, False

    def delete(self, name):
        self.deletes.append(name)
        if not self.stuck:
            self.dead.add(name)
        if self.fail:
            raise self.fail
        return "operations/1"

    def is_deleted(self, name):
        return name in self.dead


@pytest.fixture
def brk(env):
    p = pool(role_dsn(env.dsn, "gw_breaker"), 2)
    approved = {"gemini-v1": "keys/gemini-v1", "acme-v1": "keys/WRONG"}
    yield Breaker(p, env.new_store(), Keys(), approved, now=lambda: env.t)
    p.close()


def queue(env, provider="gemini"):
    return env.ctl.monitor_alert(
        {"type": "external_use", "severity": "critical", "scope_type": "provider", "scope_id": provider}
        | {"summary": "x", "suspend": True, "revoke": True}
    )


def job(env):
    return env.sql("SELECT * FROM revocation_jobs ORDER BY created_at DESC")[0]


def test_revocation_verified(env, brk):
    queue(env)
    brk.run_once()
    assert job(env)["state"] == "revoking"
    step(env, 3)
    brk.run_once()
    assert job(env)["state"] == "verified"
    assert env.sql("SELECT status FROM provider_secrets WHERE id='gemini-v1'")[0]["status"] == "revoked"
    step(env, 3)
    assert brk.run_once() == 0 and brk.client.deletes == ["keys/gemini-v1"]


def test_revocation_timeout_queries_instead_of_resending(env, brk):
    brk.client.fail = RevokeUnknown()
    queue(env)
    brk.run_once()
    assert job(env)["state"] == "unknown"
    step(env, 3)
    brk.run_once()
    assert job(env)["state"] == "verified" and len(brk.client.deletes) == 1


def test_revocation_failure_paths(env, brk):
    brk.client.stuck = True
    queue(env)
    for _ in range(25):
        brk.run_once()
        step(env, 3)
    assert job(env)["state"] == "failed" and len(brk.client.deletes) == 1
    brk.client.stuck, brk.client.fail = False, RevokeRejected("http_403")
    queue(env)  # 失敗後可重新啟動
    brk.run_once()
    assert job(env)["state"] == "failed" and len(brk.client.deletes) == 2


def test_breaker_rejects_unapproved_key(env, brk):
    queue(env, "acme")
    brk.run_once()
    assert job(env)["state"] == "rejected" and brk.client.deletes == []


# ---- GCP 設定與連線測試 ----
def test_google_check_runs_once_and_is_restricted(env, mon):
    op = env.user("operator", "operator")
    for who in (
        env.user("observer", "observer"),
        env.user("manager", "project_admin"),
        env.user("operator", "operator", projects=("research",)),
    ):
        with pytest.raises(GatewayError):
            env.ctl.request_google_check(who)
    assert mon.run_checks() == 0 and mon.source.calls["check"] == 0
    env.ctl.request_google_check(op)
    with pytest.raises(GatewayError) as e:
        env.ctl.request_google_check(op)
    assert e.value.code == "check_too_soon"
    assert (mon.run_checks(), mon.run_checks(), mon.source.calls["check"]) == (1, 0, 1)
    mon.heartbeat()
    google = env.ctl.system(op)["google"]
    assert google["check"]["result"][0]["ok"] and google["project_id"] == "proj"
    env.tick(seconds=31, beat=False)
    env.ctl.request_google_check(op)


def test_google_settings_hidden_from_project_scoped_users(env, mon):
    mon.heartbeat()
    scoped = env.user("manager", "project_admin", projects=("research",))
    d = env.ctl.system(scoped)
    assert d["google"] is None
    assert not any("google" in h["detail"] for h in d["heartbeats"])
    assert "google" not in env.ctl.overview(scoped, None, None, 24)["monitor"]["detail"]


def test_last_google_error_is_reported_and_cleared(env, mon):
    op = env.user("operator", "operator")
    mon.source.error = SourceError("http_403")
    mon.poll_external()
    mon.reconcile()
    mon.heartbeat()
    g = env.ctl.system(op)["google"]
    assert (g["external_error"], g["billing_error"]) == ("http_403", "http_403")
    mon.source.error = None
    env.tick(minutes=61, beat=False)
    mon.poll_external()
    mon.reconcile()
    mon.heartbeat()
    g = env.ctl.system(op)["google"]
    assert (g["external_error"], g["billing_error"]) == (None, None)


def test_missing_billing_view_never_queries(env, mon):
    mon.cfg = replace(mon.cfg, billing_view="")
    assert mon.reconcile() == "not_configured" and mon.source.calls["bigquery"] == 0


def test_production_rejects_incomplete_google_config():
    data = asdict(Source.cfg) | {"monitoring_url": "https://m", "bigquery_url": "https://b", "token_url": "t"}
    with pytest.raises(ValueError, match="inference_methods"):
        GoogleConfig.load(data, production=True)
    data["inference_methods"] = ["m"]
    GoogleConfig.load(data, production=True)
    with pytest.raises(ValueError, match="project_id"):
        GoogleConfig.load(data | {"project_id": "CHANGE_ME_X"}, production=True)
