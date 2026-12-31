"""管理面：角色、雙人覆核、停用與登入（T24、T29、T30、T32 的服務層）。"""

import json
import uuid
from datetime import timedelta

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from llm_gateway.authz.identity import Session, hash_password, totp
from llm_gateway.authz.service import suspend
from llm_gateway.common.errors import GatewayError


def fails(fn, *args, **kw):
    with pytest.raises(GatewayError) as e:
        fn(*args, **kw)
    return e.value.code


def quota(**over):
    base = {
        "project_id": "research",
        "allowed_aliases": ["chat-standard", "chat-second"],
        "hourly_microusd": 5_000_000,
        "daily_microusd": 10_000_000,
        "monthly_microusd": 100_000_000,
        "requests_per_minute": 200,
        "concurrency": 16,
    }
    return base | over


def propose(env, s, kind, payload, base="-", idem=None):
    return env.ctl.propose(s, kind, payload, base, "測試理由說明", idem or uuid.uuid4().hex)


@pytest.fixture
def people(env):
    return {
        "observer": env.user("observer", "observer", projects=("research",)),
        "manager": env.user("manager", "project_admin", projects=("research",)),
        "operator": env.user("operator", "operator"),
        "reviewer": env.user("reviewer", "reviewer"),
        "both": env.user("reviewer2", "reviewer", "project_admin", "operator"),
    }


def daily(env):
    return env.sql("SELECT * FROM project_settings WHERE project_id='research' ORDER BY version DESC")[0]


MORE = ["chat-standard", "chat-second", "chat-large"]


def test_t30_manager_changes_quota_directly_within_hard_limit(env, people):
    m = people["manager"]
    for version, field, value in (
        ("1", "daily_microusd", 5_000_000),
        ("2", "daily_microusd", 20_000_000),
        ("3", "hourly_microusd", 1_000_000),
        ("4", "hourly_microusd", 10_000_000),
    ):
        assert propose(env, m, "quota", quota(**{field: value}), version)["status"] == "approved"
        assert daily(env)[field] == value
    over = quota(hourly_microusd=10_000_001)
    assert fails(propose, env, m, "quota", over, "5") == "hard_limit_exceeded"
    assert daily(env)["version"] == 5
    a = env.sql("SELECT * FROM audit_log WHERE action='change_quota' ORDER BY id")[1]
    assert (a["before"]["daily_microusd"], a["after"]["daily_microusd"], a["actor"], a["result"]) == (
        5_000_000,
        20_000_000,
        "manager",
        "applied",
    )


def test_operator_may_lower_but_not_raise(env, people):
    o = people["operator"]
    assert propose(env, o, "quota", quota(hourly_microusd=1_000_000), "1")["status"] == "approved"
    assert fails(propose, env, o, "quota", quota(), "2") == "forbidden"


def test_key_limits_adjust_within_hard_limit(env, people):
    m = people["manager"]
    k = env.ctl.issue_key(m, "research", "dev", 30, None, 2_000_000, 500_000)
    pid = k["public_id"]

    def put(s, version, hourly, day):
        limits = {"hourly_microusd": hourly, "daily_microusd": day}
        return env.ctl.set_key_limits(s, pid, limits, version, "測試理由說明")

    row = env.ctl.keys(m)["keys"][0]
    assert (row["hourly_microusd"], row["daily_microusd"], row["limits_version"]) == (500_000, 2_000_000, 1)
    assert put(m, 1, 0, 2_000_000)["limits_version"] == 2
    assert fails(env.svc.authorize, env.request(k["virtual_key"])) == "credential_hourly_budget_exceeded"
    put(m, 2, 10_000_000, None)
    env.svc.authorize(env.request(k["virtual_key"]))
    assert fails(put, m, 2, 1, 1) == "version_conflict"
    assert fails(put, m, 3, 10_000_001, 1) == "hard_limit_exceeded"
    assert fails(put, m, 3, 1, 20_000_001) == "hard_limit_exceeded"
    assert fails(put, m, 3, -1, 1) == "invalid_value"
    for who in ("observer", "operator", "reviewer"):
        assert fails(put, people[who], 3, 1, 1) == "forbidden"
    outsider = env.user("outsider", "project_admin", projects=("support",))
    assert fails(put, outsider, 3, 1, 1) == "not_found"
    env.beat(external_ok=False)
    assert put(m, 3, 9_000_000, 9_000_000)["limits_version"] == 4
    assert fails(put, m, 4, None, 9_000_000) == "external_unverified"
    env.beat()
    new = env.ctl.rotate_key(m, pid, 1)["public_id"]
    got = env.sql("SELECT hourly_microusd h, daily_microusd d FROM credentials WHERE public_id=%s", new)[0]
    assert (got["h"], got["d"]) == (9_000_000, 9_000_000)
    assert env.sql("SELECT count(*) n FROM audit_log WHERE action='key_limits'")[0]["n"] == 3
    env.ctl.revoke_key(m, pid, "測試理由")
    assert fails(put, m, 4, 1, 1) == "key_inactive"
    assert fails(env.ctl.issue_key, m, "research", "x", 1, None, None, 10_000_001) == "hard_limit_exceeded"


def test_keys_can_be_listed_and_revoked_without_valid_policy(env, people):
    pid = env.key()[:19]
    (env.tmp / "p.yaml").unlink()
    assert env.ctl.keys(people["manager"])["hard"] is None
    assert env.ctl.revoke_key(people["manager"], pid, "緊急撤銷")["status"] == "revoked"


def test_t30_model_widening_needs_second_person(env, people):
    r = propose(env, people["manager"], "quota", quota(daily_microusd=5_000_000), "1")
    assert r["status"] == "approved" and daily(env)["daily_microusd"] == 5_000_000
    wider = quota(daily_microusd=9_000_000, allowed_aliases=MORE)
    r = propose(env, people["manager"], "quota", wider, "2")
    assert any("第二人" in n for n in r["notes"])
    assert r["status"] == "pending" and daily(env)["daily_microusd"] == 5_000_000
    assert fails(env.ctl.review, people["manager"], r["id"], True, "") == "forbidden"
    env.ctl.review(people["reviewer"], r["id"], True, "ok")
    assert daily(env)["daily_microusd"] == 9_000_000
    assert fails(env.ctl.review, people["reviewer"], r["id"], True, "") == "already_reviewed"
    a = env.sql("SELECT * FROM audit_log WHERE action='review_quota' AND result='approved'")[0]
    assert (a["before"]["daily_microusd"], a["after"]["daily_microusd"], a["actor"]) == (
        5_000_000,
        9_000_000,
        "reviewer",
    )


def test_self_review_conflict_and_hard_limit(env, people):
    r = propose(env, people["both"], "quota", quota(allowed_aliases=MORE), "1")
    assert fails(env.ctl.review, people["both"], r["id"], True, "") == "self_review"
    propose(env, people["manager"], "quota", quota(daily_microusd=1_000_000), "1")
    assert fails(env.ctl.review, people["reviewer"], r["id"], True, "") == "version_conflict"
    assert env.sql("SELECT status FROM change_requests WHERE id=%s", r["id"])[0]["status"] == "conflict"
    assert daily(env)["daily_microusd"] == 1_000_000
    assert fails(propose, env, people["manager"], "quota", quota(), "1") == "version_conflict"
    over = quota(daily_microusd=20_000_001)
    assert fails(propose, env, people["manager"], "quota", over, "2") == "hard_limit_exceeded"
    for bad in (quota(daily_microusd=-1), quota(daily_microusd=1.5), quota(concurrency=True)):
        assert fails(propose, env, people["manager"], "quota", bad, "2") == "invalid_value"
    assert fails(propose, env, people["manager"], "quota", quota() | {"x": 1}, "2") == "invalid_change"


def test_hard_limit_recheck_at_approval(env, people):
    wider = quota(daily_microusd=15_000_000, allowed_aliases=MORE)
    r = propose(env, people["manager"], "quota", wider, "1")
    env.bump(
        project_overrides={"research": env.policy_data["project_limits"] | {"daily_microusd": 12_000_000}}
    )
    env.beat()
    assert fails(env.ctl.review, people["reviewer"], r["id"], True, "") == "hard_limit_exceeded"
    assert daily(env)["daily_microusd"] == 10_000_000


def test_increase_blocked_while_external_unverified(env, people):
    r = propose(env, people["manager"], "quota", quota(allowed_aliases=MORE), "1")
    env.beat(external_ok=False)
    up, down = quota(daily_microusd=15_000_000), quota(daily_microusd=9_000_000)
    assert fails(propose, env, people["manager"], "quota", up, "1") == "external_unverified"
    assert fails(env.ctl.review, people["reviewer"], r["id"], True, "") == "external_unverified"
    env.beat()
    env.ctl.review(people["reviewer"], r["id"], True, "")
    env.beat(external_ok=False)
    assert propose(env, people["manager"], "quota", down, "2")["status"] == "approved"


def test_adding_model_is_a_widening(env, people):
    more = quota(allowed_aliases=["chat-standard", "chat-second", "chat-large"])
    assert propose(env, people["manager"], "quota", more, "1")["status"] == "pending"
    assert fails(propose, env, people["operator"], "quota", more, "1") == "forbidden"
    assert propose(env, people["operator"], "quota", quota(allowed_aliases=[]), "1")["status"] == "approved"


def test_null_means_hard_limit_and_counts_as_raise(env, people):
    lifted = quota(daily_microusd=None)
    assert fails(propose, env, people["operator"], "quota", lifted, "1") == "forbidden"
    assert propose(env, people["manager"], "quota", lifted, "1")["status"] == "approved"
    assert env.ctl.projects(people["manager"])["projects"][0]["effective"]["daily_microusd"] == 20_000_000


def test_proposal_idempotency(env, people):
    a = propose(env, people["manager"], "quota", quota(daily_microusd=1_000_000), "1", "same-key-1")
    b = propose(env, people["manager"], "quota", quota(daily_microusd=1_000_000), "1", "same-key-1")
    assert a["id"] == b["id"] and daily(env)["version"] == 2
    c = quota(daily_microusd=2_000_000)
    assert fails(propose, env, people["manager"], "quota", c, "2", "same-key-1") == "idempotency_conflict"


def test_t29_observer_and_cross_project(env, people):
    o, m = people["observer"], people["manager"]
    assert fails(env.ctl.issue_key, o, "research", "x", 1) == "forbidden"
    assert fails(env.ctl.emergency_suspend, o, "project", "research", "理由理由") == "forbidden"
    assert fails(env.ctl.issue_key, m, "support", "x", 1) == "forbidden"
    assert fails(propose, env, m, "quota", quota(project_id="support"), "1") == "forbidden"
    other = env.key("support")
    assert fails(env.ctl.revoke_key, m, other[:19], "理由理由") == "not_found"
    assert fails(env.ctl.keys, m, "support") == "not_found"
    assert fails(env.ctl.overview, m, "support", None, 24) == "not_found"
    assert fails(env.ctl.costs, m) == "forbidden"
    assert {k["project_id"] for k in env.ctl.keys(m)["keys"]} <= {"research"}
    assert [p["id"] for p in env.ctl.projects(m)["projects"]] == ["research"]
    env.sent(other)
    assert env.ctl.overview(m, None, None, 24)["totals"]["requests"] == 0
    assert env.ctl.system(m)["secrets"] == []


def test_key_lifecycle(env, people):
    m = people["manager"]
    k = env.ctl.issue_key(m, "research", "dev", 30)
    stored = env.sql("SELECT * FROM credentials WHERE public_id=%s", k["public_id"])[0]
    assert k["virtual_key"] not in str(stored) and k["virtual_key"].split("_")[2] not in json.dumps(
        env.ctl.keys(m), default=str
    )
    assert k["virtual_key"].split("_")[2] not in str(env.sql("SELECT * FROM audit_log"))
    new = env.ctl.rotate_key(m, k["public_id"], 1)
    env.svc.authorize(env.request(k["virtual_key"]))
    env.svc.authorize(env.request(new["virtual_key"]))
    env.consume()
    env.tick(hours=2)
    assert fails(env.svc.authorize, env.request(k["virtual_key"])) == "invalid_api_key"
    env.svc.authorize(env.request(new["virtual_key"]))
    assert fails(env.ctl.rotate_key, m, k["public_id"], 1) == "key_inactive"
    for bad in ({"days": 0}, {"days": 366}):
        assert fails(env.ctl.issue_key, m, "research", "x", **bad) == "invalid_expiry"
    assert fails(env.ctl.issue_key, m, "research", "x", 1, ["chat-large"]) == "alias_not_allowed"


def test_t24_lift_requires_two_people_and_healthy_monitor(env, people):
    op = people["operator"]
    r = env.ctl.emergency_suspend(op, "project", "research", "疑似外洩")
    env.ctl.emergency_suspend(op, "project", "research", "疑似外洩")
    assert env.sql("SELECT count(*) n FROM suspensions")[0]["n"] == 1
    assert fails(env.ctl.incident_action, op, r["incident_id"], "close", "結案理由") == "incident_active"
    sid = env.sql("SELECT id FROM suspensions")[0]["id"]
    c = propose(env, people["both"], "lift_suspension", {"suspension_id": sid})
    assert fails(env.ctl.review, people["both"], c["id"], True, "") == "self_review"
    env.beat(budget_ok=False)
    assert fails(env.ctl.review, people["reviewer"], c["id"], True, "") == "monitor_not_ready"
    env.beat()
    env.ctl.review(people["reviewer"], c["id"], True, "")
    env.svc.authorize(env.request(env.key()))
    env.ctl.incident_action(op, r["incident_id"], "close", "已完成處理")


def test_t32_lift_blocked_until_leaked_key_verified_dead(env, people):
    op = people["operator"]
    env.sql("UPDATE users SET totp_secret='JBSWY3DPEHPK3PXP' WHERE username='operator'")
    code = totp("JBSWY3DPEHPK3PXP", int(env.t.timestamp()) // 30)
    assert fails(env.ctl.revoke_upstream, op, "gemini-v1", "金鑰外洩", "000000") == "reauth_required"
    first = env.ctl.revoke_upstream(op, "gemini-v1", "金鑰外洩", code)
    assert fails(env.ctl.revoke_upstream, op, "gemini-v1", "金鑰外洩", code) == "reauth_required"  # 不可重放
    env.tick(30)
    again = totp("JBSWY3DPEHPK3PXP", int(env.t.timestamp()) // 30)
    assert env.ctl.revoke_upstream(op, "gemini-v1", "金鑰外洩", again)["job"]["id"] == first["job"]["id"]
    sid = env.sql("SELECT id FROM suspensions WHERE scope_type='provider'")[0]["id"]
    c = propose(env, op, "lift_suspension", {"suspension_id": sid})
    assert fails(env.ctl.review, people["reviewer"], c["id"], True, "") == "revocation_incomplete"
    env.sql("UPDATE revocation_jobs SET state='verified'")
    env.sql("UPDATE provider_secrets SET status='revoked' WHERE id='gemini-v1'")
    env.ctl.review(people["reviewer"], c["id"], True, "")
    key = env.key()
    req = env.request(key)
    t = env.svc.authorize(req)["ticket"]
    assert fails(env.svc.redeem, env.redeem_in(req, t)) == "credential_unavailable"
    c = propose(env, op, "activate_secret", {"secret_id": "gemini-v2"})
    env.ctl.review(people["reviewer"], c["id"], True, "")
    env.sent(key)  # 原虛擬金鑰無須重發
    assert fails(propose, env, op, "activate_secret", {"secret_id": "gemini-v1"}) == "secret_state"


def test_alias_switch(env, people):
    op = people["operator"]
    old = env.request(env.key())
    ticket = env.svc.authorize(old)["ticket"]
    c = propose(env, op, "alias_switch", {"alias": "chat-standard", "version": 2}, "1")
    assert set(c["before"]["projects"]) == {"research", "support"}
    env.ctl.review(people["reviewer"], c["id"], True, "")
    assert fails(env.svc.redeem, env.redeem_in(old, ticket)) == "route_version_mismatch"
    bad = {"alias": "chat-second", "version": 2}
    assert fails(propose, env, op, "alias_switch", bad, "1") == "route_not_approved"
    assert fails(propose, env, people["manager"], "alias_switch", bad, "1") == "forbidden"


def test_resolve_pending(env, people):
    req = env.sent(env.key())
    env.settle(req, "unknown", "usage_missing")
    usage = {
        "prompt_tokens": 10,
        "completion_tokens": 5,
        "total_tokens": 15,
        "cached_tokens": 0,
        "billable_output_tokens": 5,
    }
    p = {"request_id": req.request_id, "usage": usage}
    c = propose(env, people["operator"], "resolve_pending", p)
    assert env.counters()[1] > 0
    env.ctl.review(people["reviewer"], c["id"], True, "")
    assert env.counters() == (3 + 13, 0)
    assert fails(propose, env, people["operator"], "resolve_pending", p) == "not_pending"
    p2 = p | {"usage": usage | {"prompt_tokens": -1}}
    assert fails(propose, env, people["operator"], "resolve_pending", p2) == "invalid_usage"


def test_monitor_can_only_tighten_and_auto_revoke_follows_policy(env):
    alert = {
        "type": "external_use",
        "severity": "critical",
        "scope_type": "provider",
        "scope_id": "gemini",
        "summary": "x",
        "suspend": True,
        "revoke": True,
    }
    env.bump(anomaly=env.policy_data["anomaly"] | {"auto_revoke_on_external_use": False})
    env.beat()
    assert env.ctl.monitor_alert(alert)["jobs"] == []
    env.bump(anomaly=env.policy_data["anomaly"] | {"auto_revoke_on_external_use": True})
    env.beat()
    a, b = env.ctl.monitor_alert(alert), env.ctl.monitor_alert(alert)
    assert a["jobs"][0]["id"] == b["jobs"][0]["id"] and a["incident_id"] == b["incident_id"]
    assert env.sql("SELECT count(*) n FROM revocation_jobs")[0]["n"] == 1


def test_overview_numbers(env, people):
    key = env.key()
    a, b, c = env.sent(key), env.sent(key), env.request(key)
    env.settle(a)
    env.settle(b, "unknown", "x")
    env.svc.authorize(c)
    fails(env.svc.authorize, env.request(key, "chat-large"))
    d = env.ctl.overview(people["observer"], None, None, 24)
    t = d["totals"]
    assert (t["requests"], t["denied"]) == (3, 1)
    assert t["reserved"] == c.cost_bound_microusd and t["pending"] == b.cost_bound_microusd
    assert t["remaining"] == 10_000_000 - sum(env.counters())
    assert d["paid_requests_allowed"] and sum(x["amount"] for x in d["trend"]) == sum(env.counters())
    env.t += timedelta(seconds=70)
    d = env.ctl.overview(people["observer"], None, None, 24)
    assert not d["paid_requests_allowed"] and d["problem"] == "monitor_unavailable"


# ---- 身分 ----
def test_local_login(env, monkeypatch):
    ident = env.ctl.identity
    env.sql(
        "UPDATE users SET password_hash=%s, totp_secret='JBSWY3DPEHPK3PXP' WHERE username='operator'",
        hash_password("pw"),
    )

    def code(o=0):
        return totp("JBSWY3DPEHPK3PXP", int(env.t.timestamp()) // 30 + o)

    assert fails(ident.login_local, "operator", "pw", code()) == "local_login_disabled"
    monkeypatch.setenv("LOCAL_LOGIN", "enabled")
    for args in (("operator", "bad", code()), ("operator", "pw", "123"), ("nobody", "pw", code())):
        assert fails(ident.login_local, *args) == "login_failed"
    r = ident.login_local("operator", "pw", code())
    assert fails(ident.login_local, "operator", "pw", code()) == "login_failed"  # 驗證碼不可重放
    s = ident.session(r["token"])
    assert isinstance(s, Session) and s.local
    assert r["token"] not in str(env.sql("SELECT * FROM sessions"))
    env.tick(minutes=10)
    ident.session(r["token"], touch=False)
    env.tick(minutes=6)
    assert fails(ident.session, r["token"]) == "session_expired"  # 背景更新不延長閒置
    r = ident.login_local("operator", "pw", code())
    env.sql("UPDATE users SET roles='{observer}' WHERE username='operator'")
    assert ident.session(r["token"]).roles == {"observer"}  # 降權立即生效
    ident.logout(r["token"])
    assert fails(ident.session, r["token"]) == "session_expired"
    for _ in range(5):
        fails(ident.login_local, "operator", "bad", "000000")
    env.tick(30)
    assert fails(ident.login_local, "operator", "pw", code()) == "login_failed"  # 已鎖定
    env.tick(minutes=6)
    ident.login_local("operator", "pw", code())


def test_oidc_login(env, monkeypatch, tmp_path):
    ident = env.ctl.identity
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key())) | {
        "kid": "k1",
        "alg": "RS256",
        "use": "sig",
    }
    (tmp_path / "jwks.json").write_text(json.dumps({"keys": [jwk]}))
    monkeypatch.setenv("OIDC_ISSUER", "https://idp")
    monkeypatch.setenv("OIDC_CLIENT_ID", "console")
    monkeypatch.setenv("OIDC_JWKS_FILE", str(tmp_path / "jwks.json"))
    env.sql("UPDATE users SET oidc_subject='sub-1' WHERE username='operator'")
    import time

    now = int(time.time())
    base = {"iss": "https://idp", "aud": "console", "sub": "sub-1", "iat": now, "exp": now + 60, "nonce": "n"}

    def token(signer=key, alg="RS256", **over):
        return jwt.encode(base | {"amr": ["pwd", "mfa"]} | over, signer, algorithm=alg, headers={"kid": "k1"})

    r = ident.login_oidc(token(), "n")
    assert not ident.session(r["token"]).local
    assert fails(ident.login_oidc, token(), "other") == "login_failed"
    assert fails(ident.login_oidc, token(amr=["pwd"]), "n") == "mfa_required"
    assert fails(ident.login_oidc, token(sub="stranger"), "n") == "forbidden"
    for over in ({"iss": "https://evil"}, {"aud": "x"}, {"exp": now - 5}):
        assert fails(ident.login_oidc, token(**over), "n") == "login_failed"
    evil = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    assert fails(ident.login_oidc, token(evil), "n") == "login_failed"
    assert fails(ident.login_oidc, token("x" * 32, "HS256"), "n") == "login_failed"


def test_suspension_helper_reports_new(env):
    with env.pool.connection() as c:
        assert suspend(c, env.t, "model", "chat-standard", "a", "r")
        assert not suspend(c, env.t, "model", "chat-standard", "a", "r")
