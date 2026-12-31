"""故障與止損情境（T06、T10、T13、T22、T25、T33）。每項測試結束時恢復可用。"""

import threading
import time

import httpx
import pytest
from e2e import Admin, body, calls, client, fake_set, paid, sql, state_of, wait_for


@pytest.fixture(scope="module")
def admin(stack):
    return Admin(stack, "admin")


@pytest.fixture(scope="module")
def key(admin):
    return admin.key()


@pytest.fixture(autouse=True)
def healthy(stack, key):
    yield
    wait_for(lambda: paid(stack, key)[0] == 200, 15)


def test_kms_down_denies_without_sending(stack, key):
    before = calls(stack)
    fake_set(stack, toggles={"kms_down": True})
    status, code = paid(stack, key)
    fake_set(stack, toggles={"kms_down": False})
    assert (status, code) == (503, "kms_unavailable") and calls(stack) == before
    row = sql(stack, "SELECT * FROM requests ORDER BY created_at DESC LIMIT 1")[0]
    assert row["state"] == "released" and row["sent_at"] is None


def test_t06_control_down_denies(stack, key):
    before = calls(stack)
    stack.stop("authorization", kill=True)
    try:
        status, code = paid(stack, key)
    finally:
        stack.start("authorization")
    assert status == 503 and code in ("control_unavailable", "route_not_ready") and calls(stack) == before


def test_control_lost_midstream_stops_and_reconciles(stack, key):
    with (
        client(stack, key) as c,
        c.stream("POST", "chat/completions", json=body("[[long]]", stream=True)) as s,
    ):
        rid = s.headers["x-request-id"]
        it = s.iter_lines()
        next(it)
        stack.stop("authorization", kill=True)
        try:
            text = "\n".join(it)
        finally:
            stack.start("authorization")
    assert "[DONE]" not in text
    assert state_of(stack, rid)["state"] in ("sending", "pending_review")
    assert state_of(stack, rid)["settled_microusd"] is None


def test_t22_monitor_down_denies(stack, key):
    """停止 D 後把最後回報時間往前撥過 60 秒門檻，避免空等。"""
    before = calls(stack)
    stack.stop("monitor", kill=True)
    try:
        sql(stack, "UPDATE heartbeats SET at = at - interval '61 seconds' WHERE component='monitor'")
        out = paid(stack, key)
    finally:
        stack.start("monitor")
    assert out == (503, "monitor_unavailable") and calls(stack) == before


def test_proxy_crash_keeps_reservation(stack, key):
    result = {}

    def go():
        with client(stack, key) as c:
            result["r"] = c.post("chat/completions", json=body("[[slow]]"))

    before = calls(stack)
    t = threading.Thread(target=go)
    t.start()
    wait_for(lambda: calls(stack) == before + 1)
    stack.stop("proxy", kill=True)
    t.join(20)
    stack.start("proxy")
    r = result["r"]
    assert r.status_code == 502 and r.json()["error"]["code"] == "proxy_interrupted"
    rid = r.headers["x-request-id"]
    assert state_of(stack, rid)["state"] == "sending"
    # 把時間推過總逾時，由 C 的回收工作轉為待查
    sql(
        stack,
        "UPDATE requests SET redeemed_at = redeemed_at - interval '10 minutes' WHERE request_id=%s",
        rid,
    )
    row = wait_for(lambda: (x := state_of(stack, rid))["state"] == "pending_review" and x, 12)
    assert row["reason"] == "abandoned_after_redeem" and row["settled_microusd"] is None
    assert calls(stack) == before + 1


def test_t10_policy_tampering_and_rollback(stack, key):
    path = stack.root / "policy" / "security_policy.yaml"
    good, sig = path.read_bytes(), path.with_name(path.name + ".sig").read_bytes()
    before = calls(stack)
    path.write_bytes(good.replace(b"daily_microusd: 50000000", b"daily_microusd: 90000000"))
    assert paid(stack, key)[1] == "policy_signature_invalid"
    path.write_bytes(good)
    assert paid(stack, key)[0] == 200
    # 新版本生效後放回舊的有效簽章檔：拒絕降版
    stack.publish_policy(stack.policy | {"version": stack.policy["version"] + 1})
    wait_for(lambda: paid(stack, key)[0] == 200, 30)
    stack_new = path.read_bytes(), path.with_name(path.name + ".sig").read_bytes()
    path.with_name(path.name + ".sig").write_bytes(sig)
    path.write_bytes(good)
    assert paid(stack, key)[1] == "policy_rollback"
    path.with_name(path.name + ".sig").write_bytes(stack_new[1])
    path.write_bytes(stack_new[0])
    assert calls(stack) >= before + 2


def test_revoked_key_and_suspension_stop_running_stream(stack, admin):
    vk = admin.key()
    with (
        client(stack, vk) as c,
        c.stream("POST", "chat/completions", json=body("[[long]]", stream=True)) as s,
    ):
        it = s.iter_lines()
        next(it)
        admin.post(f"/keys/{'_'.join(vk.split('_')[:2])}/revoke", reason="測試撤銷")
        t0 = time.monotonic()
        text = "\n".join(it)
    assert time.monotonic() - t0 < 10 and "[DONE]" not in text
    assert paid(stack, vk) == (401, "invalid_api_key")


def test_admin_api_unreachable_from_inference_port(stack):
    r = httpx.get(f"{stack.gateway_url}/admin/v1/system")
    assert r.status_code == 404
