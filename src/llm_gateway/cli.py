"""管理與應變 CLI。經 mTLS 呼叫 C 的管理 API；F 停機時仍可使用。

秘密只從受保護輸入讀取，不接受命令列參數。
連線設定：LLMGW_ADMIN_URL、LLMGW_TLS_CERT、LLMGW_TLS_KEY、LLMGW_TLS_CA
"""

from __future__ import annotations

import argparse
import base64
import getpass
import json
import os
import secrets
import ssl
import sys
from pathlib import Path

import httpx

from .common.money import usd
from .common.server import TLSFiles, client_context
from .proxy import envelope

SESSION = Path(os.environ.get("LLMGW_SESSION_FILE", Path.home() / ".llmgw-session.json"))


def protected(prompt: str) -> str:
    """終端機隱藏輸入；非互動時由 stdin 讀一行。"""
    if sys.stdin.isatty():
        return getpass.getpass(prompt)
    return sys.stdin.readline().rstrip("\r\n")


class Client:
    def __init__(self):
        try:
            tls = TLSFiles(*(os.environ[f"LLMGW_TLS_{k}"] for k in ("CERT", "KEY", "CA")))
            url = os.environ["LLMGW_ADMIN_URL"]
        except KeyError as exc:
            raise SystemExit(f"缺少環境變數 {exc.args[0]}") from None
        self.http = httpx.Client(base_url=url, verify=client_context(tls), timeout=15, trust_env=False)
        self.session = json.loads(SESSION.read_text()) if SESSION.exists() else {}

    def call(self, method: str, path: str, body=None, **params) -> dict:
        headers = {}
        if self.session:
            headers = {
                "authorization": f"Bearer {self.session['token']}",
                "x-csrf-token": self.session["csrf"],
            }
        try:
            r = self.http.request(
                method,
                path,
                json=body,
                headers=headers,
                params={k: v for k, v in params.items() if v is not None},
            )
            data = r.json()
        except (httpx.HTTPError, ValueError):
            hint = "" if method == "GET" else "結果待確認，請先查詢狀態再決定是否重送。"
            raise SystemExit(f"無法連線至授權服務。{hint}") from None
        if r.status_code != 200:
            err = data.get("error", {})
            raise SystemExit(f"{err.get('message', '操作失敗')}（{err.get('code')}）")
        return data

    def login(self, username: str) -> None:
        self.session = {}
        body = {
            "username": username,
            "password": protected("密碼："),
            "totp": protected("驗證碼："),
        }
        data = self.call("POST", "/admin/v1/session", body)
        fd = os.open(SESSION, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump({k: data[k] for k in ("token", "csrf")}, f)
        print(f"已登入：{data['username']}")

    def change(self, kind: str, payload: dict, base: str, reason: str) -> None:
        r = self.call(
            "POST",
            "/admin/v1/changes",
            {
                "kind": kind,
                "payload": payload,
                "base_version": base,
                "reason": reason,
                "idempotency_key": secrets.token_hex(12),
            },
        )
        print(f"{r['id']}  {'已生效' if r['status'] == 'approved' else '待第二人覆核'}")
        for n in r.get("notes", []):
            print("注意：", n)


def show(data) -> None:
    print(json.dumps(data, ensure_ascii=False, indent=2))


def import_secret(c: Client, a) -> None:
    """在匯入端加密；明文不經過 C，也不寫入磁碟。需要 KMS 加密權限。"""
    system = c.call("GET", "/admin/v1/system")
    if not system["policy"]:
        raise SystemExit("安全政策無效，無法匯入。")
    env = system["policy"]["environment"]
    context = envelope.aad(env, a.provider, a.endpoint_id, a.version)
    plaintext = bytearray(protected("上游金鑰：").strip().encode())
    token = protected("KMS 加密用的短期存取權杖：").strip()
    if not plaintext:
        raise SystemExit("未輸入金鑰。")
    dek, nonce, ciphertext, tag = envelope.seal(plaintext, context)
    plaintext[:] = bytes(len(plaintext))
    try:
        r = httpx.post(
            f"{a.kms_url}/v1/{a.kms_key}:encrypt",
            json=envelope.kms_body("plaintext", dek, context),
            headers={"Authorization": f"Bearer {token}"},
            verify=ssl.create_default_context(cafile=a.kms_ca),
            timeout=15,
            trust_env=False,
        )
        r.raise_for_status()
        wrapped = base64.b64decode(r.json()["ciphertext"])
    except (httpx.HTTPError, KeyError, ValueError):
        raise SystemExit("KMS 加密失敗，未匯入。") from None
    finally:
        dek[:] = bytes(len(dek))
    show(
        c.call(
            "POST",
            "/admin/v1/secrets",
            {
                "id": f"{a.provider}-v{a.version}",
                "provider": a.provider,
                "endpoint_id": a.endpoint_id,
                "version": a.version,
                "environment": env,
                "ciphertext": ciphertext.hex(),
                "nonce": nonce.hex(),
                "tag": tag.hex(),
                "wrapped_dek": wrapped.hex(),
                "kms_key": a.kms_key,
                "external_key_name": a.external_key_name,
            },
        )
    )
    print("請將此版本加入 E 的核准撤銷清單，再以 activate-secret 申請切換。")


def micro(usd_value: float | None, default: int | None = None) -> int | None:
    return default if usd_value is None else round(usd_value * 1_000_000)


def set_key_limits(c: Client, a) -> None:
    keys = c.call("GET", "/admin/v1/keys")["keys"]
    k = next((x for x in keys if x["public_id"] == a.public_id), None)
    if k is None:
        raise SystemExit("查無此虛擬金鑰。")
    body = {
        "hourly_microusd": micro(a.hourly, k["hourly_microusd"]),
        "daily_microusd": micro(a.daily, k["daily_microusd"]),
        "base_version": k["limits_version"],
        "reason": a.reason,
    }
    show(c.call("POST", f"/admin/v1/keys/{a.public_id}/limits", body))


def set_quota(c: Client, a) -> None:
    p = next((x for x in c.call("GET", "/admin/v1/projects")["projects"] if x["id"] == a.project), None)
    if p is None:
        raise SystemExit("查無專案。")
    s = p["settings"]
    payload = {
        "project_id": a.project,
        "allowed_aliases": a.models.split(",") if a.models is not None else s["allowed_aliases"],
        "hourly_microusd": micro(a.hourly, s["hourly_microusd"]),
        "daily_microusd": micro(a.daily, s["daily_microusd"]),
        "monthly_microusd": micro(a.monthly, s["monthly_microusd"]),
        "requests_per_minute": s["requests_per_minute"] if a.rpm is None else a.rpm,
        "concurrency": s["concurrency"] if a.concurrency is None else a.concurrency,
    }
    c.change("quota", payload, str(s["version"]), a.reason)


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="llmgw", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    sub = p.add_subparsers(dest="cmd", required=True)

    def cmd(name, help_, *args, reason=False):
        s = sub.add_parser(name, help=help_)
        for flags, kw in args:
            s.add_argument(flags, **kw)
        if reason:
            s.add_argument("--reason", required=True)
        return s

    def pos(name, **kw):
        return (name, kw)

    def opt(name, **kw):
        return (name, kw)

    cmd("login", "登入", pos("username"))
    cmd("logout", "登出")
    cmd(
        "issue-key",
        "核發虛擬金鑰",
        pos("project"),
        pos("owner"),
        opt("--days", type=int, default=90),
        opt("--hourly", type=float, help="每小時金額上限（美元）"),
        opt("--daily", type=float, help="每日金額上限（美元）"),
    )
    cmd(
        "set-key-limits",
        "調整單把虛擬金鑰的額度（美元）",
        pos("public_id"),
        opt("--hourly", type=float),
        opt("--daily", type=float),
        reason=True,
    )
    cmd("rotate-key", "輪替虛擬金鑰", pos("public_id"), opt("--overlap-hours", type=int, default=24))
    cmd("revoke-key", "撤銷虛擬金鑰", pos("public_id"), reason=True)
    cmd("keys", "列出虛擬金鑰", opt("--project"))
    cmd("quota", "查詢額度", opt("--project"))
    cmd(
        "set-quota",
        "設定軟性額度（美元）",
        pos("project"),
        opt("--hourly", type=float),
        opt("--daily", type=float),
        opt("--monthly", type=float),
        opt("--rpm", type=int),
        opt("--concurrency", type=int),
        opt("--models", help="以逗號分隔"),
        reason=True,
    )
    cmd("policy", "查詢唯讀硬性政策")
    cmd("status", "查詢總覽")
    cmd(
        "import-secret",
        "匯入上游金鑰版本",
        pos("provider"),
        pos("endpoint_id"),
        pos("version", type=int),
        opt("--kms-key", required=True),
        opt("--external-key-name", required=True),
        opt("--kms-url", default="https://cloudkms.googleapis.com"),
        opt("--kms-ca"),
    )
    cmd("activate-secret", "申請切換上游金鑰", pos("secret_id"), reason=True)
    cmd(
        "switch-alias",
        "申請切換模型映射",
        pos("alias"),
        pos("version", type=int),
        pos("current"),
        reason=True,
    )
    scopes = ["project", "credential", "model", "provider", "global"]
    cmd("suspend", "立即暫停", pos("scope", choices=scopes), pos("target"), reason=True)
    cmd("revoke-upstream", "撤銷上游金鑰", pos("secret_id"), reason=True)
    cmd("incidents", "列出事件與停用")
    cmd("lift", "申請解除停用", pos("suspension_id"), reason=True)
    cmd("changes", "列出變更申請")
    cmd("approve", "核准變更", pos("change_id"), opt("--note", default=""))
    cmd("reject", "退回變更", pos("change_id"), opt("--note", default=""))
    cmd("reconcile", "申請重跑對帳", opt("--hours", type=int, default=72))
    cmd("close-incident", "事件結案", pos("incident_id"), reason=True)
    return p


def main(argv: list[str] | None = None) -> None:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")
    a = parser().parse_args(argv)
    c = Client()
    match a.cmd:
        case "login":
            c.login(a.username)
        case "logout":
            c.call("DELETE", "/admin/v1/session")
            SESSION.unlink(missing_ok=True)
        case "issue-key" | "rotate-key":
            if a.cmd == "issue-key":
                body = {"project_id": a.project, "owner": a.owner, "days": a.days}
                body |= {"hourly_microusd": micro(a.hourly), "daily_microusd": micro(a.daily)}
                r = c.call("POST", "/admin/v1/keys", body)
            else:
                r = c.call("POST", f"/admin/v1/keys/{a.public_id}/rotate", {"overlap_hours": a.overlap_hours})
            print("只顯示一次，請立即保存：", file=sys.stderr)
            print(r["virtual_key"])
        case "set-key-limits":
            set_key_limits(c, a)
        case "revoke-key":
            show(c.call("POST", f"/admin/v1/keys/{a.public_id}/revoke", {"reason": a.reason}))
        case "keys":
            for k in c.call("GET", "/admin/v1/keys", project=a.project)["keys"]:
                print(
                    k["public_id"], k["project_id"], k["owner"], k["status"], k["expires_at"], usd(k["spent"])
                )
        case "quota":
            for p in c.call("GET", "/admin/v1/projects")["projects"]:
                if a.project in (None, p["id"]):
                    print(
                        f"{p['id']}  近 60 分鐘 {usd(p['used_hour'])}／{usd(p['effective']['hourly_microusd'])}"
                        f"  今日 {usd(p['used_today'])}／{usd(p['effective']['daily_microusd'])}"
                        f"  本月 {usd(p['used_month'])}／{usd(p['effective']['monthly_microusd'])}"
                    )
        case "set-quota":
            set_quota(c, a)
        case "policy":
            d = c.call("GET", "/admin/v1/system")
            show({k: d[k] for k in ("policy", "policy_digest", "policy_error")})
        case "status":
            d = c.call("GET", "/admin/v1/overview")
            print("付費推論：", "允許" if d["paid_requests_allowed"] else f"已停止（{d['problem']}）")
            print("今日已結算", usd(d["totals"]["settled"]), " 預留", usd(d["totals"]["reserved"]))
            print("待處理事件", len(d["incidents"]))
        case "import-secret":
            import_secret(c, a)
        case "activate-secret":
            c.change("activate_secret", {"secret_id": a.secret_id}, "-", a.reason)
        case "switch-alias":
            c.change("alias_switch", {"alias": a.alias, "version": a.version}, a.current, a.reason)
        case "suspend":
            show(
                c.call(
                    "POST",
                    "/admin/v1/suspensions",
                    {"scope_type": a.scope, "scope_id": a.target, "reason": a.reason},
                )
            )
            print("入口已阻擋。這不代表外部盜用已停止。")
        case "revoke-upstream":
            body = {"secret_id": a.secret_id, "reason": a.reason, "totp": protected("驗證碼：")}
            show(c.call("POST", "/admin/v1/revocations", body))
        case "incidents":
            d = c.call("GET", "/admin/v1/incidents")
            for s in d["suspensions"]:
                print("停用", s["id"], f"{s['scope_type']}:{s['scope_id']}", s["reason"])
            for i in d["incidents"]:
                print("事件", i["id"], i["severity"], i["status"], i["summary"])
                for j in i["jobs"]:
                    print("  撤銷", j["secret_id"], j["state"], j["detail"])
        case "lift":
            c.change("lift_suspension", {"suspension_id": a.suspension_id}, "-", a.reason)
        case "changes":
            for x in c.call("GET", "/admin/v1/changes")["changes"]:
                print(x["id"], x["status"], x["kind"], x["project_id"] or "全域", x["requester"], x["reason"])
        case "approve" | "reject":
            body = {"approve": a.cmd == "approve", "note": a.note}
            print(c.call("POST", f"/admin/v1/changes/{a.change_id}/review", body)["status"])
        case "reconcile":
            show(c.call("POST", "/admin/v1/reconcile", {"lookback_hours": a.hours}))
        case "close-incident":
            body = {"action": "close", "note": a.reason}
            show(c.call("POST", f"/admin/v1/incidents/{a.incident_id}", body))


if __name__ == "__main__":
    main()
