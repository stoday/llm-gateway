"""管理 CLI：F 停機時仍可應變；敏感資料只由標準輸入讀取。"""

import contextlib
import io
import os
import subprocess
import sys

import pytest
from e2e import external_ready, fresh_totp, paid, sql, tls

from llm_gateway import cli as cli_module
from llm_gateway.cli import parser


@pytest.fixture(scope="module")
def cli(stack, tmp_path_factory):
    stack.stop("console")
    home = tmp_path_factory.mktemp("cli")

    def run(user, *args, stdin="", ok=True):
        t = tls(stack, "cli")
        conf = {
            "LLMGW_ADMIN_URL": f"https://localhost:{stack.ports['admin']}",
            "LLMGW_TLS_CERT": t.cert,
            "LLMGW_TLS_KEY": t.key,
            "LLMGW_TLS_CA": t.ca,
            "LLMGW_SESSION_FILE": str(home / f"{user}.json"),
        }
        if args[0] == "login":  # 以真實程序驗證進入點
            p = subprocess.run(
                [sys.executable, "-m", "llm_gateway.cli", *args],
                env=os.environ | conf, input=stdin, capture_output=True, text=True, encoding="utf-8", timeout=40,
            )  # fmt: skip
            assert (p.returncode == 0) == ok, p.stdout + p.stderr
            return p.stdout
        out, code = io.StringIO(), None
        with pytest.MonkeyPatch.context() as m, contextlib.redirect_stdout(out):
            for k, v in conf.items():
                m.setenv(k, v)
            m.setattr(cli_module, "SESSION", home / f"{user}.json")
            m.setattr(sys, "stdin", io.StringIO(stdin))
            try:
                cli_module.main(list(args))
            except SystemExit as exc:
                code = exc.code
        assert (code is None) == ok, f"{code} {out.getvalue()}"
        return out.getvalue() if ok else str(code)

    for u in ("admin", "reviewer"):
        run(u, "login", u, stdin=f"{stack.creds['users'][u]['password']}\n{fresh_totp(stack, u)}\n")
        if os.name == "posix":
            assert (home / f"{u}.json").stat().st_mode & 0o777 == 0o600
    return run


def test_secrets_are_never_arguments():
    text = parser().format_help() + "".join(
        s.format_help() for s in parser()._subparsers._group_actions[0].choices.values()
    )
    assert not any(f"--{w}" in text for w in ("password", "totp", "secret", "token", "api-key"))


def test_key_lifecycle(stack, cli):
    key = cli("admin", "issue-key", "research", "cli-user").strip()
    pid = "_".join(key.split("_")[:2])
    assert paid(stack, key)[0] == 200 and pid in cli("admin", "keys", "--project", "research")
    new = cli("admin", "rotate-key", pid, "--overlap-hours", "0").strip()
    assert paid(stack, key)[0] == 401 and paid(stack, new)[0] == 200
    cli("admin", "revoke-key", "_".join(new.split("_")[:2]), "--reason", "測試撤銷")
    assert paid(stack, new)[0] == 401


def test_quota_is_direct_but_models_need_second_person(stack, cli):
    external_ready(stack)
    assert "已生效" in cli("admin", "set-quota", "support", "--daily", "2", "--reason", "調降額度")
    assert "US$2" in cli("admin", "quota", "--project", "support").replace("$ ", "$")
    assert "已生效" in cli(
        "admin", "set-quota", "support", "--daily", "4", "--hourly", "3", "--reason", "放寬額度"
    )
    assert "US$3" in cli("admin", "quota", "--project", "support").replace("$ ", "$")
    out = cli(
        "admin", "set-quota", "support", "--models", "chat-standard,chat-second", "--reason", "增加模型"
    )
    assert "待第二人覆核" in out
    cid = out.split()[0]
    cli("admin", "approve", cid, ok=False)
    assert cli("reviewer", "approve", cid).strip() == "approved"
    cli("admin", "set-quota", "support", "--daily", "999", "--reason", "超過硬上限", ok=False)


def test_key_hourly_limit(stack, cli):
    external_ready(stack)
    key = cli("admin", "issue-key", "research", "cli-hourly", "--hourly", "0").strip()
    pid = "_".join(key.split("_")[:2])
    assert paid(stack, key) == (429, "credential_hourly_budget_exceeded")
    cli("admin", "set-key-limits", pid, "--hourly", "1", "--reason", "放寬金鑰")
    assert paid(stack, key)[0] == 200
    cli("admin", "set-key-limits", pid, "--hourly", "999", "--reason", "超過硬上限", ok=False)


def test_import_secret_encrypts_locally(stack, cli):
    plain = next(k for k in stack.creds["upstream"]["gemini"] if k.endswith("v2"))
    row = sql(stack, "SELECT kms_key FROM provider_secrets LIMIT 1")[0]
    out = cli(
        "admin", "import-secret", "gemini", "gemini-openai-v1beta", "3",
        "--kms-key", row["kms_key"], "--external-key-name", stack.key_name("gemini", 2),
        "--kms-url", f"{stack.fakes_url}/kms", "--kms-ca", str(stack.root / "pki" / "fakes-ca.crt"),
        stdin=f"{plain}\nfake-short-lived-token\n",
    )  # fmt: skip
    assert plain not in out
    assert sql(stack, "SELECT status FROM provider_secrets WHERE id='gemini-v3'")[0]["status"] == "staged"
    cid = cli("admin", "activate-secret", "gemini-v3", "--reason", "輪替上游金鑰").split()[0]
    cli("reviewer", "approve", cid)
    key = cli("admin", "issue-key", "research", "cli-user").strip()
    assert paid(stack, key)[0] == 200


def test_emergency_without_console(stack, cli):
    key = cli("admin", "issue-key", "research", "cli-user").strip()
    assert "不代表外部盜用已停止" in cli("admin", "suspend", "project", "research", "--reason", "緊急停用")
    assert paid(stack, key)[0] == 403
    line = next(x for x in cli("admin", "incidents").splitlines() if x.startswith("停用"))
    cid = cli("admin", "lift", line.split()[1], "--reason", "確認完成").split()[0]
    assert paid(stack, key)[0] == 403
    cli("reviewer", "approve", cid)
    assert paid(stack, key)[0] == 200
    assert "允許" in cli("admin", "status") and "驗" not in cli("admin", "logout")
    cli("admin", "status", ok=False)
