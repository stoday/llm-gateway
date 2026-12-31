"""授權、預留、核銷與結算（T05、T06、T16、T21、T23、T38 的服務層）。"""

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime

import psycopg
import pytest
from conftest import role_dsn, usage_of

from llm_gateway.authz.service import PresendIn, SettleIn, suspend
from llm_gateway.common.errors import GatewayError


def fails(fn, *args):
    with pytest.raises(GatewayError) as e:
        fn(*args)
    return e.value.code


def set_quota(env, **kw):
    cols = {
        "hourly_microusd": None,
        "daily_microusd": 10_000_000,
        "monthly_microusd": 100_000_000,
        "requests_per_minute": 200,
        "concurrency": 16,
    }
    cols |= kw
    env.sql(
        "INSERT INTO project_settings (project_id,version,allowed_aliases,hourly_microusd,daily_microusd,"
        "monthly_microusd,requests_per_minute,concurrency,updated_by) SELECT 'research', max(version)+1, ARRAY['chat-standard',"
        "'chat-second'], %s, %s, %s, %s, %s, 't' FROM project_settings WHERE project_id='research'",
        *cols.values(),
    )


def test_happy_path_settles_once(env):
    key = env.key()
    req = env.sent(key)
    settled, reserved = env.counters()
    assert settled == 0 and reserved == req.cost_bound_microusd
    first = env.settle(req)
    again = env.settle(req)
    assert (first["duplicate"], again["duplicate"]) == (False, True)
    assert env.counters() == (first["settled_microusd"], 0)
    for scope in (("global", "*"), ("provider", "gemini"), ("credential", req.virtual_key[:19])):
        assert env.counters(*scope) == (first["settled_microusd"], 0)
    kinds = [r["kind"] for r in env.sql("SELECT kind FROM ledger_entries ORDER BY id")]
    assert kinds == ["reserve", "settle"]


def test_t05_twenty_parallel_only_two(env):
    """上限 10、已結算 8、預留 1，20 筆各 0.4 → 恰好 2 筆。"""
    key = env.key()
    probe = env.request(key)
    unit = probe.cost_bound_microusd
    set_quota(env, daily_microusd=unit * 25)
    env.sql(
        "INSERT INTO budget_counters (scope_type,scope_id,period,settled,reserved)"
        " VALUES ('project','research','2026-12-29',%s,%s)",
        unit * 20,
        unit * 5 // 2,
    )
    reqs = [env.request(key) for _ in range(20)]

    def go(r):
        try:
            env.svc.authorize(r)
            return "ok"
        except GatewayError as e:
            return e.code

    with ThreadPoolExecutor(20) as ex:
        out = list(ex.map(go, reqs))
    assert out.count("ok") == 2
    assert set(out) == {"ok", "project_daily_budget_exceeded"}


def test_hourly_budget_is_rolling_and_race_free(env):
    """跨整點不會重新計算，滿 60 分鐘才釋出；20 筆並行也不會超額。"""
    key = env.key()
    unit = env.request(key).cost_bound_microusd
    set_quota(env, hourly_microusd=unit * 3)
    reqs = [env.request(key) for _ in range(20)]

    def go(r):
        try:
            env.svc.authorize(r)
            return "ok"
        except GatewayError as e:
            return e.code

    with ThreadPoolExecutor(20) as ex:
        out = list(ex.map(go, reqs))
    assert out.count("ok") == 3 and set(out) == {"ok", "project_hourly_budget_exceeded"}


def test_hourly_budget_releases_after_sixty_minutes(env):
    key = env.key()
    req = env.sent(key)
    spent = env.settle(req)["settled_microusd"]
    env.consume()
    unit = req.cost_bound_microusd
    set_quota(env, hourly_microusd=unit + spent - 1)
    env.tick(minutes=59)
    assert fails(env.svc.authorize, env.request(key)) == "project_hourly_budget_exceeded"
    env.tick(minutes=2)
    env.sent(key)
    # 未結清的預留即使超過 60 分鐘仍計入
    env.consume()
    env.tick(minutes=61)
    assert fails(env.svc.authorize, env.request(key)) == "project_hourly_budget_exceeded"


def test_key_hourly_budget_only_affects_that_key(env):
    unit = env.request(env.key()).cost_bound_microusd
    small, other = env.key(hourly=unit), env.key()
    env.svc.authorize(env.request(small))
    assert fails(env.svc.authorize, env.request(small)) == "credential_hourly_budget_exceeded"
    env.svc.authorize(env.request(other))


def test_hourly_hard_limit_wins_over_database_value(env):
    key = env.key()
    unit = env.request(key).cost_bound_microusd
    set_quota(env, hourly_microusd=10**12)
    env.bump(project_overrides={"research": env.policy_data["project_limits"] | {"hourly_microusd": unit}})
    env.beat()
    env.svc.authorize(env.request(key))
    assert fails(env.svc.authorize, env.request(key)) == "project_hourly_budget_exceeded"


def test_idempotency_under_race_and_across_keys(env):
    key, other = env.key(), env.key()
    reqs = [env.request(key, idempotency_key="demo-1") for _ in range(8)]

    def go(r):
        try:
            env.svc.authorize(r)
            return 200
        except GatewayError as e:
            return e.status

    with ThreadPoolExecutor(8) as ex:
        assert sorted(ex.map(go, reqs)) == [200] + [409] * 7
    assert env.counters()[1] == reqs[0].cost_bound_microusd
    env.svc.authorize(env.request(other, idempotency_key="demo-1"))
    changed = env.request(key, idempotency_key="demo-1", fingerprint="b" * 64)
    assert fails(env.svc.authorize, changed) == "idempotency_conflict"
    env.sql("UPDATE requests SET ticket_expires_at=ticket_expires_at")
    env.tick(hours=25)
    env.svc.sweep()
    env.consume()
    assert fails(env.svc.authorize, env.request(key, idempotency_key="demo-1")) == "idempotency_key_used"


@pytest.mark.parametrize(
    "bad", ["", "x", "vk_a_b", "vk_1_2_3", "Bearer x", "vk_" + "0" * 16 + "_" + "0" * 64]
)
def test_invalid_keys(env, bad):
    assert fails(env.svc.authorize, env.request(bad)) == "invalid_api_key"
    assert fails(env.svc.models, bad) == "invalid_api_key"


def test_expired_and_revoked_key(env):
    key = env.key()
    pid = key[:19]
    env.ctl.revoke_key(env.user("manager", "project_admin"), pid, "測試撤銷")
    assert fails(env.svc.authorize, env.request(key)) == "invalid_api_key"
    key = env.key()
    env.tick(days=31)
    assert fails(env.svc.authorize, env.request(key)) == "invalid_api_key"


def test_t21_model_and_limits(env):
    key = env.key("support")
    assert fails(env.svc.authorize, env.request(key, "chat-second")) == "model_not_allowed"
    assert [m["id"] for m in env.svc.models(key)] == ["chat-standard"]
    key = env.key()
    assert fails(env.svc.authorize, env.request(key, out=5000)) == "max_tokens_exceeded"
    assert fails(env.svc.authorize, env.request(key, tokens=200_001)) == "input_too_large"
    assert fails(env.svc.authorize, env.request(key, cost_bound_microusd=1)) == "route_version_mismatch"
    narrow = env.key(allowed_aliases=["chat-second"])
    assert fails(env.svc.authorize, env.request(narrow)) == "model_not_allowed"
    assert env.sql("SELECT count(*) n FROM requests")[0]["n"] == 0
    codes = {r["reason"] for r in env.sql("SELECT reason FROM audit_log WHERE result='denied'")}
    assert {"model_not_allowed", "max_tokens_exceeded"} <= codes


def test_database_cannot_exceed_hard_limit(env):
    """即使資料庫額度遭竄改，仍受簽署政策約束。"""
    set_quota(env, daily_microusd=10**12)
    key = env.key()
    unit = env.request(key).cost_bound_microusd
    env.bump(project_overrides={"research": env.policy_data["project_limits"] | {"daily_microusd": unit}})
    env.beat()
    env.svc.authorize(env.request(key))
    assert fails(env.svc.authorize, env.request(key)) == "project_daily_budget_exceeded"


def test_rate_concurrency_and_short_windows(env):
    key = env.key()
    set_quota(env, concurrency=2)
    a = env.request(key)
    env.svc.authorize(a)
    env.svc.authorize(env.request(key))
    assert fails(env.svc.authorize, env.request(key)) == "project_concurrency_exceeded"
    env.settle(a, "not_sent", "worker_start_failed")
    env.svc.authorize(env.request(key))
    set_quota(env, requests_per_minute=3)
    assert fails(env.svc.authorize, env.request(key)) == "project_rate_limited"
    set_quota(env)
    env.consume()
    env.tick(61)
    env.svc.authorize(env.request(key))


def test_t16_minute_cap_blocks_without_monitor(env):
    key = env.key()
    unit = env.request(key).cost_bound_microusd
    limits = env.policy_data["project_limits"] | {"per_minute_microusd": unit * 2}
    env.bump(project_overrides={"research": limits})
    env.beat()
    done = env.sent(key)
    env.settle(done, c=1000)
    pending = env.sent(key)
    env.settle(pending, "unknown", "usage_missing")
    assert fails(env.svc.authorize, env.request(key)) == "project_minute_budget_exceeded"
    env.consume()
    env.tick(61)
    env.svc.authorize(env.request(key))  # 已結算者移出時窗，待查預留仍占用
    assert fails(env.svc.authorize, env.request(key)) == "project_minute_budget_exceeded"


def test_t23_ticket_binding_and_replay(env):
    key = env.key()
    req = env.request(key)
    t = env.svc.authorize(req)["ticket"]
    assert fails(env.svc.redeem, env.redeem_in(req, "wrong")) == "ticket_invalid"
    env.svc.redeem(env.redeem_in(req, t))
    assert fails(env.svc.redeem, env.redeem_in(req, t)) == "ticket_replayed"
    for change in (
        {"model_id": "other"},
        {"max_output": 999},
        {"fingerprint": "b" * 64},
        {"endpoint_id": "x"},
    ):
        req = env.request(key)
        t = env.svc.authorize(req)["ticket"]
        before = env.counters()[1]
        assert fails(env.svc.redeem, env.redeem_in(req, t, **change)) == "ticket_mismatch"
        assert env.counters()[1] == before - req.cost_bound_microusd  # 確定未送出，退回預留
        assert fails(env.svc.redeem, env.redeem_in(req, t)) == "ticket_replayed"


def test_parallel_redeem_succeeds_once(env):
    req = env.request(env.key())
    t = env.svc.authorize(req)["ticket"]

    def go(_):
        try:
            env.svc.redeem(env.redeem_in(req, t))
            return 1
        except GatewayError:
            return 0

    with ThreadPoolExecutor(8) as ex:
        assert sum(ex.map(go, range(8))) == 1


def test_old_tickets_die_on_changes(env):
    key = env.key()

    def ticket():
        r = env.request(key)
        return env.redeem_in(r, env.svc.authorize(r)["ticket"])

    r = ticket()
    env.tick(16)
    assert fails(env.svc.redeem, r) == "ticket_expired"
    r = ticket()
    env.bump()
    env.beat()
    assert fails(env.svc.redeem, r) == "policy_changed"
    r = ticket()
    env.sql("UPDATE active_aliases SET version=2 WHERE alias='chat-standard'")
    assert fails(env.svc.redeem, r) == "route_version_mismatch"
    r = ticket()
    env.ctl.revoke_key(env.user("operator", "operator"), key[:19], "外洩處理")
    assert fails(env.svc.redeem, r) == "invalid_api_key"
    assert env.counters() == (0, 0)


def test_suspension_stops_every_stage(env):
    key = env.key()
    a, b, c = env.request(key), env.request(key), env.sent(key)
    ta, tb = env.svc.authorize(a)["ticket"], env.svc.authorize(b)["ticket"]
    env.svc.redeem(env.redeem_in(b, tb))
    with env.pool.connection() as conn:
        suspend(conn, env.t, "project", "research", "test", "x")
    assert fails(env.svc.redeem, env.redeem_in(a, ta)) == "access_suspended"
    assert (
        fails(env.svc.presend, PresendIn(request_id=b.request_id, worker_instance="w1")) == "access_suspended"
    )
    assert env.svc.stream_check(c.request_id, 1) == {"continue": False, "reason": "access_suspended"}
    assert fails(env.svc.authorize, env.request(key)) == "access_suspended"
    assert env.svc.models(key) == []
    env.svc.authorize(env.request(env.key("support")))  # 其他專案不受影響
    assert env.counters()[1] == c.cost_bound_microusd


def test_presend_is_single_use_and_worker_bound(env):
    key = env.key()
    req = env.sent(key)
    again = PresendIn(request_id=req.request_id, worker_instance="w1")
    assert fails(env.svc.presend, again) == "send_not_permitted"
    req = env.request(key)
    env.svc.redeem(env.redeem_in(req, env.svc.authorize(req)["ticket"]))
    other = PresendIn(request_id=req.request_id, worker_instance="w2")
    assert fails(env.svc.presend, other) == "send_not_permitted"


def test_t06_unknown_keeps_reservation_until_usage(env):
    req = env.sent(env.key())
    env.settle(req, "unknown", "upstream_stream_interrupted")
    assert env.counters() == (0, req.cost_bound_microusd)
    # 之後宣稱未送出不得退款
    env.settle(req, "not_sent", "connect_failed")
    assert env.counters() == (0, req.cost_bound_microusd)
    r = env.settle(req)
    assert env.counters() == (r["settled_microusd"], 0)
    assert env.settle(req)["duplicate"]


def test_not_sent_claim_after_send_is_not_trusted(env):
    key = env.key()
    req = env.sent(key)
    env.settle(req, "not_sent", "worker_failed")
    assert env.counters()[1] == req.cost_bound_microusd
    req = env.sent(key)
    env.settle(req, "not_sent", "connect_failed")
    assert env.sql("SELECT state FROM requests WHERE request_id=%s", req.request_id)[0]["state"] == "released"


def test_usage_without_send_is_not_settled(env):
    req = env.request(env.key())
    env.svc.authorize(req)
    env.svc.settle(SettleIn(request_id=req.request_id, outcome="completed", reason="x", usage=usage_of(1, 1)))
    assert env.sql("SELECT state FROM requests")[0]["state"] == "pending_review"


def test_overrun_is_fully_recorded_and_suspends_model(env):
    key = env.key()
    req = env.sent(key)
    r = env.settle(req, c=50_000)
    assert r["settled_microusd"] > req.cost_bound_microusd
    assert env.counters() == (r["settled_microusd"], 0)
    assert fails(env.svc.authorize, env.request(key)) == "service_suspended"
    assert (
        env.sql("SELECT severity FROM incidents WHERE type='cost_exceeded_reservation'")[0]["severity"]
        == "critical"
    )


def test_sweep_after_crash(env):
    key = env.key()
    never, sent = env.request(key), env.sent(key)
    env.svc.authorize(never)
    env.tick(60)
    assert env.svc.sweep() == {"released": 1, "pending_review": 0}
    env.tick(200)
    assert env.svc.sweep() == {"released": 0, "pending_review": 1}
    assert env.counters() == (0, sent.cost_bound_microusd)
    assert env.svc.sweep() == {"released": 0, "pending_review": 0}


def test_t38_settles_with_original_price(env):
    key = env.key()
    req = env.sent(key)
    env.sql("UPDATE active_aliases SET version=2 WHERE alias='chat-standard'")
    r = env.settle(req, p=1000, c=1000)
    assert r["settled_microusd"] == 300 + 2500
    new = env.sent(key)
    assert env.settle(new, p=1000, c=1000)["settled_microusd"] == 1250 + 10000


def test_cross_day_settles_into_reservation_day(env):
    key = env.key()
    env.t = datetime(2026, 12, 31, 15, 59, 50, tzinfo=UTC)  # 台北 23:59:50
    env.beat()
    req = env.sent(key)
    env.tick(20)
    env.settle(req)
    env.svc.authorize(env.request(key))
    rows = {r["period"]: r for r in env.sql("SELECT * FROM budget_counters WHERE scope_type='project'")}
    assert rows["2026-12-31"]["settled"] > 0 and rows["2026-12-31"]["reserved"] == 0
    assert rows["2027-01-01"]["settled"] == 0 and rows["2027-01"]["reserved"] > 0


@pytest.mark.parametrize("detail", ["stale", "digest", "lag"])
def test_monitor_gate(env, detail):
    key = env.key()
    env.svc.authorize(env.request(key))
    if detail == "stale":
        env.tick(61, beat=False)
        want = "monitor_unavailable"
    elif detail == "digest":
        env.ctl.heartbeat("monitor", 1, "other", {})
        want = "policy_version_mismatch"
    else:
        env.settle(env.sent(key))
        env.tick(61)
        want = "monitor_lagging"
    assert fails(env.svc.authorize, env.request(key)) == want


def test_unverified_and_unapproved_routes(env):
    key = env.key()
    env.sql("UPDATE active_aliases SET version=2 WHERE alias='chat-second'")
    assert "chat-second" not in [r["alias"] for r in env.svc.routes()]
    env.sql("UPDATE active_aliases SET version=1 WHERE alias='chat-second'")
    req = env.request(key, "chat-second")
    env.bump(approved_models=env.policy_data["approved_models"][:2])
    env.beat()
    assert fails(env.svc.authorize, req) == "route_not_ready"
    with pytest.raises(psycopg.errors.CheckViolation):
        env.sql(
            "INSERT INTO provider_profiles (provider,version,endpoint_id,adapter_type,adapter_version,capabilities,"
            "verification) VALUES ('gemini',9,'e','native',1,'{}','verified')"
        )


def test_request_status_is_project_scoped(env):
    key = env.key()
    req = env.sent(key)
    env.settle(req)
    s = env.svc.request_status(env.key(), req.request_id)
    assert s["status"] == "settled" and set(s["usage"]) == {
        "prompt_tokens",
        "completion_tokens",
        "total_tokens",
    }
    assert "gemini" not in str(s)
    assert fails(env.svc.request_status, env.key("support"), req.request_id) == "request_not_found"


def denied_sql(dsn, query):
    with psycopg.connect(dsn) as c, pytest.raises(psycopg.Error) as e:
        c.execute(query)
    return type(e.value).__name__


def test_t03_t19_database_roles(env):
    req = env.sent(env.key())
    env.settle(req)
    a, d, e = (role_dsn(env.dsn, r) for r in ("gw_authz", "gw_monitor", "gw_breaker"))
    no = "InsufficientPrivilege"
    cases = [
        (a, "UPDATE audit_log SET actor='x'"),
        (a, "DELETE FROM ledger_entries"),
        (a, "UPDATE prices SET input_microusd_per_m=1"),
        (a, "INSERT INTO model_aliases SELECT * FROM model_aliases"),
        (a, "UPDATE users SET roles='{operator}'"),
        (a, "UPDATE provider_profiles SET verification='verified'"),
        (a, "CREATE TABLE x (a int)"),
        (d, "UPDATE suspensions SET lifted_at=now()"),
        (d, "SELECT * FROM provider_secrets"),
        (d, "SELECT digest FROM credentials"),
        (d, "UPDATE budget_counters SET settled=0"),
        (d, "INSERT INTO revocation_jobs (id) VALUES ('x')"),
        (e, "SELECT ciphertext FROM provider_secrets"),
        (e, "SELECT * FROM requests"),
        (e, "INSERT INTO provider_secrets (id) VALUES ('x')"),
        (e, "UPDATE suspensions SET lifted_at=now()"),
    ]
    for dsn, q in cases:
        assert denied_sql(dsn, q) == no, q
    # 連資料庫擁有者也會被追加式觸發器擋下
    assert denied_sql(env.dsn, "UPDATE audit_log SET actor='x'") == "RaiseException"
    assert denied_sql(env.dsn, "DELETE FROM ledger_entries") == "RaiseException"


def test_t13_revoked_secret_cannot_return(env):
    env.sql("UPDATE provider_secrets SET status='revoked' WHERE id='gemini-v2'")
    with pytest.raises(psycopg.errors.RaiseException):
        env.sql("UPDATE provider_secrets SET status='active' WHERE id='gemini-v2'")
