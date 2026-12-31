"""簽署政策（T19、T22）：任何異常都關閉付費路徑。"""

import pytest
import yaml

from llm_gateway.common.errors import GatewayError
from llm_gateway.policy import PolicyError, SecurityPolicy, parse_policy
from llm_gateway.policy_tool import diff


def code(env):
    with pytest.raises(PolicyError) as e:
        env.store.current()
    return e.value.code


def test_tampered_missing_and_unsigned(env):
    f = env.tmp / "p.yaml"
    good, sig = f.read_bytes(), env.tmp / "p.yaml.sig"
    f.write_bytes(good.replace(b"daily_microusd: 20000000", b"daily_microusd: 90000000"))
    assert code(env) == "policy_signature_invalid"
    f.unlink()
    assert code(env) == "policy_missing"
    f.write_bytes(good)
    env.store.current()
    keep = sig.read_bytes()
    sig.unlink()
    assert code(env) == "policy_missing"
    sig.write_bytes(b"!!!")
    assert code(env) == "policy_signature_invalid"
    sig.write_bytes(keep)
    env.store.current()


def test_expiry_and_rollback(env):
    old = dict(env.policy_data)
    env.bump()
    assert env.store.current()[0].version == 2
    env.policy_data = old
    env.publish()
    assert code(env) == "policy_rollback"
    env.publish(version=2, timezone="UTC")  # 同版本不同內容
    assert code(env) == "policy_rollback"
    env.publish(version=3)
    env.store.current()
    env.t = env.t.replace(year=2028)
    assert code(env) == "policy_expired"


def test_rollback_survives_restart(env):
    env.bump()
    env.svc.policy()
    env.publish(version=1)
    env.svc.policies = env.new_store()
    env.svc._seen_digest = None
    with pytest.raises(GatewayError) as e:
        env.svc.policy()
    assert e.value.code == "policy_rollback"


@pytest.mark.parametrize(
    "mutate",
    [
        lambda t: t + "\nversion: 9\n",
        lambda t: t + "\nunknown: 1\n",
        lambda t: t.replace("currency: USD", "currency: null"),
        lambda t: t.replace("currency: USD", ""),
        lambda t: t.replace("max_output_tokens: 4096", "max_output_tokens: '4096'"),
        lambda t: t.replace("max_output_tokens: 4096", "max_output_tokens: 0"),
        lambda t: t.replace("auto_revoke_on_external_use: true", "auto_revoke_on_external_use: 1"),
        lambda t: t.replace("schema_version: 1", "schema_version: 2"),
        lambda t: "!!python/object/apply:os.system ['echo x']",
        lambda t: "[]",
    ],
)
def test_strict_schema(env, mutate):
    text = yaml.safe_dump(env.policy_data)
    parse_policy(text.encode())
    with pytest.raises(PolicyError):
        parse_policy(mutate(text).encode())


def test_override_can_only_tighten(env):
    big = env.policy_data["project_limits"] | {"daily_microusd": 10**12, "concurrency": 2}
    env.bump(project_overrides={"research": big})
    hard = env.store.current()[0].project_hard("research")
    assert (hard.daily_microusd, hard.concurrency) == (20_000_000, 2)


def test_diff_lists_changes(env):
    a = SecurityPolicy.model_validate(env.policy_data)
    b = SecurityPolicy.model_validate(env.policy_data | {"version": 2})
    assert diff(a, b) == ["version: 1 → 2"]


def test_policy_failure_blocks_payment_and_opens_incident(env):
    req = env.request(env.key())
    (env.tmp / "p.yaml.sig").write_bytes(b"AAAA")
    with pytest.raises(GatewayError) as e:
        env.svc.authorize(req)
    assert (e.value.status, e.value.code) == (503, "policy_signature_invalid")
    assert (
        env.sql("SELECT severity FROM incidents WHERE type='policy_signature_invalid'")[0]["severity"]
        == "critical"
    )
    env.bump()  # 合法新版部署，但 D 尚未一致
    with pytest.raises(GatewayError) as e:
        env.svc.authorize(req)
    assert e.value.code == "policy_version_mismatch"
    env.beat()
    env.svc.authorize(req)
