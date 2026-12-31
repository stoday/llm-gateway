"""並行容量、逐請求程序與服務身分（T03、T17、T18）。"""

import json
import ssl
from concurrent.futures import ThreadPoolExecutor

import httpx
import pytest
from e2e import Admin, body, children, client, fake_state, sql, tls, wait_for

from llm_gateway.common.server import client_context


@pytest.fixture(scope="module")
def admin(stack):
    return Admin(stack, "admin")


@pytest.fixture(scope="module")
def key(admin):
    return admin.key()


def test_t18_capacity_is_bounded(stack, key):
    def go(_):
        with client(stack, key) as c:
            r = c.post("chat/completions", json=body("[[slow]]", stream=True))
            return r.status_code, r.text

    with ThreadPoolExecutor(30) as ex:
        out = list(ex.map(go, range(30)))
    ok = [t for s, t in out if s == 200]
    full = [json.loads(t)["error"]["code"] for s, t in out if s == 429]
    assert len(ok) + len(full) == 30 and len(ok) >= 8 and full
    assert set(full) <= {"capacity_exceeded", "project_concurrency_exceeded"}
    assert all("[DONE]" in t for t in ok)
    wait_for(lambda: not children(stack), 10)


def test_t17_one_process_per_request(stack, admin):
    """100 筆核准、10 筆拒絕：程序實例一對一且全部回收。"""
    key = admin.key("support")
    start = sql(stack, "SELECT now() AS t")[0]["t"]
    kms0 = fake_state(stack)["counts"]["kms"]

    def go(i):
        with client(stack, key) as c:
            bad = i % 11 == 10
            return bad, c.post(
                "chat/completions", json=body(model="chat-second" if bad else "chat-standard")
            ).status_code

    with ThreadPoolExecutor(6) as ex:
        out = list(ex.map(go, range(110)))
    assert [s for b, s in out if b] == [403] * 10
    limited = sum(s == 429 for b, s in out if not b)
    wait_for(
        lambda: not sql(stack, "SELECT 1 FROM requests WHERE state IN ('reserved','redeemed','sending')")
    )
    rows = sql(stack, "SELECT * FROM requests WHERE created_at >= %s AND project_id='support'", start)
    # support 專案每分鐘上限恰為 100 筆
    assert limited == 0 and len(rows) == 100
    assert len({r["worker_instance"] for r in rows}) == 100 and {r["state"] for r in rows} == {"settled"}
    assert fake_state(stack)["counts"]["kms"] - kms0 == 100
    wait_for(lambda: not children(stack), 10)


def test_t03_peer_identity(stack):
    """A、D、F 的憑證不能使用資料介面；資料介面與管理介面的 CA 不通用。"""
    data, adm = (f"https://localhost:{stack.ports[p]}" for p in ("data", "admin"))
    payload = {"request_id": "x", "worker_instance": "w"}
    with pytest.raises(httpx.HTTPError):
        httpx.post(f"{data}/data/v1/presend", json=payload, verify=client_context(tls(stack, "monitor")))
    anon = ssl.create_default_context(cafile=str(stack.root / "pki" / "data-ca.crt"))
    with pytest.raises(httpx.HTTPError):
        httpx.get(f"{data}/data/v1/routes", verify=anon)
    for cn, path in (("console", "/control/v1/heartbeat"), ("monitor", "/admin/v1/session")):
        r = httpx.post(adm + path, json={}, verify=client_context(tls(stack, cn)))
        assert r.status_code in (400, 403)
        if cn == "console":
            good = {"policy_version": 1, "policy_digest": "x", "detail": {}}
            r = httpx.post(adm + path, json=good, verify=client_context(tls(stack, cn)))
        else:
            r = httpx.post(
                adm + path,
                json={"username": "a", "password": "b", "totp": "1"},
                verify=client_context(tls(stack, cn)),
            )
        assert (r.status_code, r.json()["error"]["code"]) == (403, "peer_not_allowed")
