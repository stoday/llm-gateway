"""外部盜用止損全流程（T13、T25、T33）。獨立堆疊，避免其他測試的真實流量掩蓋合成盜用量。"""

import time

import pytest
from e2e import Admin, calls, fake_set, fake_state, paid, sql, wait_for


@pytest.fixture(scope="module")
def admin(stack):
    return Admin(stack, "admin")


@pytest.fixture(scope="module")
def key(admin):
    return admin.key()


def test_t25_t33_external_theft_isolated_and_revoked(stack, admin, key):
    """真實輪詢週期：D 發現 Google 端未知用量 → C 停用 → E 撤銷 → 雙人復原。"""
    before = calls(stack)
    fake_set(stack, external_minutes_ago=[2, 2, 3, 3, 4, 4])
    t0 = time.monotonic()
    job = wait_for(
        lambda: [j for j in sql(stack, "SELECT * FROM revocation_jobs") if j["state"] == "verified"], 90
    )[0]
    print("偵測至確認失效秒數", round(time.monotonic() - t0, 1))
    assert job["secret_id"] == "gemini-v1"
    state = fake_state(stack)
    assert list(state["deleted"]) == [stack.key_name("gemini", 1)]
    status, code = paid(stack, key)
    assert status == 503 and code in ("service_suspended", "route_not_ready", "credential_unavailable")
    assert paid(stack, key, model="chat-second")[0] == 200  # 另一供應商不受影響
    assert all(c["provider"] == "acme" for c in fake_state(stack)["calls"][before:])
    # 復原：切換新版本金鑰，再解除停用；都要第二人核准
    fake_set(stack, reset_external=True)
    reviewer = Admin(stack, "reviewer")

    def approve(kind, payload):
        r = admin.post(
            "/changes",
            kind=kind,
            payload=payload,
            base_version="-",
            reason="完成輪替後復原",
            idempotency_key=kind,
        )
        own = admin.http.post(f"/admin/v1/changes/{r['id']}/review", json={"approve": True, "note": ""})
        assert r["status"] == "pending" and own.status_code == 403
        assert reviewer.post(f"/changes/{r['id']}/review", approve=True, note="")["status"] == "approved"

    approve("activate_secret", {"secret_id": "gemini-v2"})
    sus = [s for s in admin.get("/incidents")["suspensions"] if s["scope_type"] == "provider"]
    approve("lift_suspension", {"suspension_id": sus[0]["id"]})
    assert paid(stack, key)[0] == 200
    assert fake_state(stack)["calls"][-1]["key"].endswith("v2")
