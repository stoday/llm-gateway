"""端對端測試輔助：登入、金鑰與狀態查詢。"""

from __future__ import annotations

import time

import httpx
import psutil
import psycopg
from psycopg.rows import dict_row

from llm_gateway.authz.identity import totp
from llm_gateway.common.server import TLSFiles, client_context


def tls(stack, cn, ca="admin") -> TLSFiles:
    d = stack.root / "pki"
    return TLSFiles(str(d / f"{cn}.crt"), str(d / f"{cn}.key"), str(d / f"{ca}-ca.crt"))


def fresh_totp(stack, user) -> str:
    """驗證碼不可重用；取下一個尚未用過且仍被接受的時間步。"""
    used = stack.__dict__.setdefault("_steps", {})
    now = int(time.time()) // 30
    step = max(used.get(user, 0) + 1, now)
    while step > int(time.time()) // 30 + 1:
        time.sleep(0.5)
    used[user] = step
    return totp(stack.creds["users"][user]["totp"], step)


class Admin:
    """經 CLI 憑證直接呼叫 C 的管理 API。"""

    def __init__(self, stack, user):
        self.http = httpx.Client(
            base_url=f"https://localhost:{stack.ports['admin']}",
            verify=client_context(tls(stack, "cli")),
            timeout=20,
        )
        body = {
            "username": user,
            "password": stack.creds["users"][user]["password"],
            "totp": fresh_totp(stack, user),
        }
        r = self.http.post("/admin/v1/session", json=body)
        assert r.status_code == 200, r.text
        self.http.headers.update(
            {
                "authorization": f"Bearer {r.json()['token']}",
                "x-csrf-token": r.json()["csrf"],
            }
        )

    def post(self, path, **body):
        r = self.http.post(f"/admin/v1{path}", json=body)
        assert r.status_code == 200, r.text
        return r.json()

    def get(self, path):
        r = self.http.get(f"/admin/v1{path}")
        assert r.status_code == 200, r.text
        return r.json()

    def key(self, project="research", **kw):
        return self.post("/keys", project_id=project, owner="e2e", days=30, **kw)["virtual_key"]


def client(stack, key) -> httpx.Client:
    return httpx.Client(
        base_url=f"{stack.gateway_url}/v1/",
        headers={"authorization": f"Bearer {key}"},
        timeout=90,
        trust_env=False,
    )


def body(text="你好", **over):
    return {"model": "chat-standard", "messages": [{"role": "user", "content": text}]} | over


def fake_state(stack) -> dict:
    with stack.fakes() as f:
        return f.get("/_test/state").json()


def fake_set(stack, **kw) -> None:
    with stack.fakes() as f:
        f.post("/_test/set", json=kw).raise_for_status()


def calls(stack) -> int:
    return len(fake_state(stack)["calls"])


def sql(stack, query, *args):
    with psycopg.connect(stack.owner_dsn, row_factory=dict_row) as c:
        cur = c.execute(query, args)
        return cur.fetchall() if cur.description else None


def wait_for(fn, timeout=20, every=0.2):
    end = time.monotonic() + timeout
    while True:
        value = fn()
        if value:
            return value
        assert time.monotonic() < end, "逾時"
        time.sleep(every)


def state_of(stack, rid):
    rows = sql(stack, "SELECT * FROM requests WHERE request_id=%s", rid)
    return rows[0] if rows else None


def paid(stack, key, **over) -> tuple[int, str | None]:
    """送出一筆一般請求，回傳狀態碼與錯誤碼。"""
    with client(stack, key) as c:
        r = c.post("chat/completions", json=body(**over))
    return r.status_code, None if r.status_code == 200 else r.json()["error"]["code"]


def children(stack):
    out = []
    for c in psutil.Process(stack.procs["proxy"].pid).children(recursive=True):
        try:
            if any("spawn_main" in a for a in c.cmdline()):
                out.append(c.pid)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass
    return out


def finished(stack, rid) -> dict:
    """結算在回應送出後才寫入；等到請求離開執行中狀態。"""
    return wait_for(
        lambda: (r := state_of(stack, rid)) and r["state"] not in ("reserved", "redeemed", "sending") and r
    )


def external_ready(stack) -> None:
    """等 D 完成第一次外部用量檢查並經定期回報送出；未驗證前禁止放寬。"""
    wait_for(
        lambda: sql(
            stack, "SELECT 1 FROM heartbeats WHERE component='monitor' AND (detail->>'external_ok')::boolean"
        )
    )
