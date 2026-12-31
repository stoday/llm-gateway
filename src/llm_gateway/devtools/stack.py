"""在單機啟動完整的雙 VM 拓撲供開發與測試：真實 PostgreSQL、mTLS、簽署政策與子程序，外部服務使用假上游。

uv run llmgw-dev up              啟動並顯示網址與登入資訊
uv run llmgw-dev totp operator   顯示目前驗證碼
uv run llmgw-dev gcp --project … 設定並檢查真實的 GCP 專案與帳單來源
uv run llmgw-dev up --gcp        改接真實 Gemini 與帳單，會產生費用；資料與模擬環境分開
"""

from __future__ import annotations

import argparse
import base64
import copy
import getpass
import json
import os
import secrets
import signal
import socket
import ssl
import subprocess
import sys
import time
from datetime import UTC, datetime, timedelta
from importlib import resources
from pathlib import Path

import httpx
import psycopg
import yaml

from ..authz import catalog
from ..authz.identity import hash_password, totp
from ..common import pki
from ..common.db import migrate
from ..console import labels
from ..policy_tool import keygen, sign
from ..proxy import envelope
from . import gcp as gcp_tools

USERS = {
    "observer": (["observer"], ["research"]),
    "manager": (["project_admin"], ["research"]),
    "operator": (["operator", "observer"], ["*"]),
    "reviewer": (["reviewer", "observer"], ["*"]),
    "admin": (["project_admin", "operator"], ["*"]),
}
PROJECT = "llm-gateway-dev"


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def default_policy() -> dict:
    text = (resources.files("llm_gateway.devtools") / "dev_policy.yaml").read_text(encoding="utf-8")
    p = yaml.safe_load(text)
    now = datetime.now(UTC).replace(microsecond=0)
    p["issued_at"] = (now - timedelta(minutes=1)).isoformat()
    p["expires_at"] = (now + timedelta(days=90)).isoformat()
    return p


def default_catalog() -> dict:
    text = (resources.files("llm_gateway.devtools") / "dev_catalog.yaml").read_text(encoding="utf-8")
    return yaml.safe_load(text)


class DevStack:
    def __init__(
        self,
        root: Path,
        ports: dict[str, int] | None = None,
        env: dict | None = None,
        uds: bool = False,
        owner_dsn: str | None = None,
        gcp: gcp_tools.Settings | None = None,
        ask_key=None,
        new_key: bool = False,
    ):
        self.root = root
        self.gcp, self.ask_key, self.new_key = gcp, ask_key, new_key
        self.broker: gcp_tools.TokenBroker | None = None
        self.env = env or {}
        self.uds = uds
        self.procs: dict[str, subprocess.Popen] = {}
        self.started: dict[str, datetime] = {}
        names = ("fakes", "data", "admin", "proxy", "gateway", "console")
        self.ports = {n: (ports or {}).get(n) or free_port() for n in names}
        self.pg = None
        self.owner_dsn = owner_dsn
        self.policy = default_policy()
        root.mkdir(parents=True, exist_ok=True)

    # ---- 準備 ----
    def prepare(self, catalog_data: dict | None = None) -> None:
        fresh = not (self.root / "credentials.json").exists()
        if fresh:
            self._pki()
            keygen(self.root / "policy-signing.key", self.root / "policy.pub", None)
            self._secrets()
        else:
            self.creds = json.loads((self.root / "credentials.json").read_text(encoding="utf-8"))
            old = self.root / "policy" / "security_policy.yaml"
            self.policy = yaml.safe_load(old.read_text(encoding="utf-8"))
            if datetime.fromisoformat(self.policy["expires_at"]) < datetime.now(UTC) + timedelta(days=7):
                self.policy |= {k: default_policy()[k] for k in ("issued_at", "expires_at")}
                self.policy["version"] += 1
            self._upgrade_policy()
        if self.gcp:
            wanted = self.gcp.policy(self.policy)
            wanted["version"] += not fresh and wanted != self.policy
            self.policy = wanted
            self.broker = gcp_tools.TokenBroker(lambda: gcp_tools.gcloud_token(self.gcp))
        self.publish_policy(self.policy)
        self._configs()
        self._database()
        if fresh:
            self.start("fakes")
            self._seed(catalog_data or (self.gcp.catalog() if self.gcp else default_catalog()))
        if self.gcp:
            self._sync_gcp()

    def _sync_gcp(self) -> None:
        """套用最新的模型、費率與 SKU；沒有上游金鑰或要求更換時才詢問。"""
        with psycopg.connect(self.owner_dsn) as conn:
            cur = conn.execute(
                "SELECT a.version, a.price_version FROM active_aliases x JOIN model_aliases a USING (alias, version)"
                " WHERE x.alias='chat-standard'"
            ).fetchone()
            if cur[1] != self.gcp.route_id():
                top = conn.execute(
                    "SELECT max(version) FROM model_aliases WHERE alias='chat-standard'"
                ).fetchone()
                data = self.gcp.catalog(top[0] + 1)
                catalog.apply(conn, {k: data[k] for k in ("prices", "model_aliases")})
                conn.execute(
                    "UPDATE active_aliases SET version=%s WHERE alias='chat-standard'", (top[0] + 1,)
                )
            conn.execute("UPDATE prices SET sku_ids=%s WHERE provider='gemini'", (self.gcp.sku_ids,))
            last, active = conn.execute(
                "SELECT coalesce(max(version),0), count(*) FILTER (WHERE status='active') FROM provider_secrets"
                " WHERE provider='gemini'"
            ).fetchone()
            if active and not self.new_key:
                return
            plaintext = self.ask_key().strip()
            if not plaintext:
                raise SystemExit("未輸入 Gemini API 金鑰。")
            if "fakes" not in self.procs:
                self.start("fakes")
            conn.execute(
                "UPDATE provider_secrets SET status='retired' WHERE provider='gemini' AND status='active'"
            )
            self._store_secret(conn, "gemini", "gemini-openai-v1beta", last + 1, plaintext, "active")

    def _upgrade_policy(self) -> None:
        """舊的開發環境沒有每小時上限時補上預設值，並以新版本重新簽署。"""
        default = default_policy()
        scopes = [
            (self.policy[k], default[k])
            for k in ("global_limits", "provider_limits", "project_limits", "credential_limits")
        ] + [(v, default["project_limits"]) for v in self.policy["project_overrides"].values()]
        old = [(limits, d) for limits, d in scopes if "hourly_microusd" not in limits]
        for limits, d in old:
            limits["hourly_microusd"] = d["hourly_microusd"]
        self.policy["version"] += bool(old)

    def _pki(self) -> None:
        d = self.root / "pki"
        d.mkdir(exist_ok=True)
        data, admin, fakes = (pki.create_ca(d, f"{n}-ca") for n in ("data", "admin", "fakes"))
        pki.issue(d, data, "authorization")
        pki.issue(d, data, "credential-proxy")
        pki.issue(d, admin, "authorization-admin")
        for cn in ("monitor", "console", "cli"):
            pki.issue(d, admin, cn)
        pki.issue(d, fakes, "fakes")

    def _secrets(self) -> None:
        self.creds = {
            "users": {
                u: {
                    "password": secrets.token_urlsafe(12),
                    "totp": base64.b32encode(secrets.token_bytes(20)).decode(),
                }
                for u in USERS
            },
            "kms_master": secrets.token_hex(32),
            "upstream": {
                "gemini": {
                    f"SYNTH-gemini-{secrets.token_hex(12)}-v{v}": self.key_name("gemini", v) for v in (1, 2)
                },
                "acme": {f"SYNTH-acme-{secrets.token_hex(12)}-v1": self.key_name("acme", 1)},
            },
        }
        path = self.root / "credentials.json"
        path.write_text(json.dumps(self.creds, indent=2), encoding="utf-8")
        path.chmod(0o600)

    @staticmethod
    def key_name(provider: str, version: int) -> str:
        return f"projects/{PROJECT}/locations/global/keys/{provider}-v{version}"

    @property
    def fakes_url(self) -> str:
        return f"https://127.0.0.1:{self.ports['fakes']}"

    def publish_policy(self, policy: dict) -> None:
        """模擬獨立發布流程：先寫簽章再原子替換政策檔。"""
        self.policy = copy.deepcopy(policy)
        staging, live = self.root / "policy-staging", self.root / "policy"
        staging.mkdir(exist_ok=True)
        live.mkdir(exist_ok=True)
        f = staging / "security_policy.yaml"
        f.write_text(yaml.safe_dump(policy, allow_unicode=True, sort_keys=False), encoding="utf-8")
        sign(f, self.root / "policy-signing.key", None)
        for name in ("security_policy.yaml.sig", "security_policy.yaml"):
            for attempt in range(40):
                try:
                    os.replace(staging / name, live / name)
                    break
                except PermissionError:  # Windows：讀取中的檔案短暫鎖定
                    if attempt == 39:
                        raise
                    time.sleep(0.05)

    def _configs(self) -> None:
        d, ca = self.root, str(self.root / "pki" / "fakes-ca.crt")
        token = f"{self.fakes_url}/token"

        def dump(name, data):
            (d / name).write_text(yaml.safe_dump(data, allow_unicode=True), encoding="utf-8")

        dump(
            "endpoints.yaml",
            {
                "endpoints": {
                    "gemini-openai-v1beta": {"provider": "gemini", "url": gcp_tools.GEMINI_URL}
                    | ({"ca_file": gcp_tools.CA_FILE} if gcp_tools.CA_FILE else {})
                    if self.gcp
                    else {
                        "provider": "gemini",
                        "url": f"{self.fakes_url}/gemini/v1beta/openai/chat/completions",
                        "ca_file": ca,
                    },
                    "acme-openai-v1": {
                        "provider": "acme",
                        "url": f"{self.fakes_url}/acme/v1/chat/completions",
                        "ca_file": ca,
                    },
                },
                "kms": {"base_url": f"{self.fakes_url}/kms", "token_url": token, "ca_file": ca},
            },
        )
        dump(
            "monitor.yaml",
            self.gcp.monitor_config(self.broker.url)
            if self.gcp
            else {
                "provider": "gemini",
                "project_id": PROJECT,
                "monitoring_url": f"{self.fakes_url}/monitoring",
                "bigquery_url": self.fakes_url,
                "token_url": token,
                "billing_view": f"{PROJECT}.billing.gateway_view",
                "billing_service_id": "SYNTH-SERVICE",
                "query_project": "monitoring-dev",
                "inference_methods": ["fake.ChatCompletions"],
                "fx_to_usd_micro": {"USD": 1_000_000, "TWD": 31_000},
                "ca_file": ca,
            },
        )
        dump(
            "breaker.yaml",
            {
                "api_keys_url": f"{self.fakes_url}/apikeys",
                "token_url": token,
                "ca_file": ca,
                # 真實金鑰的撤銷未接上，清單留空使撤銷要求明確失敗，而非假裝成功
                "approved_keys": {}
                if self.gcp
                else {
                    f"{p}-v{v}": self.key_name(p, v) for p, v in (("gemini", 1), ("gemini", 2), ("acme", 1))
                },
            },
        )
        cert = d / "pki" / "fakes"
        (d / "fakes.json").write_text(
            json.dumps(
                {
                    "keys": self.creds["upstream"],
                    "kms_master": self.creds["kms_master"],
                    "cert": f"{cert}.crt",
                    "key": f"{cert}.key",
                }
            ),
            encoding="utf-8",
        )

    def _database(self) -> None:
        if self.owner_dsn is None:
            import pixeltable_pgserver

            # 前次被強制中止時會留下失效的 PID，使資料庫在結束時不會停止
            (self.root / "pgdata" / ".handle_pids.json").unlink(missing_ok=True)
            self.pg = pixeltable_pgserver.get_server(self.root / "pgdata", cleanup_mode="stop")
            self.owner_dsn = self.pg.get_uri()
        migrate(self.owner_dsn)

    def dsn(self, role: str) -> str:
        return self.owner_dsn.replace("postgres:", f"{role}:", 1).replace("//postgres@", f"//{role}@", 1)

    def _seed(self, data: dict) -> None:
        data = copy.deepcopy(data)
        data["users"] = [
            {
                "username": u,
                "password_hash": hash_password(self.creds["users"][u]["password"]),
                "totp_secret": self.creds["users"][u]["totp"],
                "roles": roles,
                "projects": projects,
            }
            for u, (roles, projects) in USERS.items()
        ]
        with psycopg.connect(self.owner_dsn) as conn:
            catalog.apply(conn, data)
            if self.gcp:
                return
            endpoints = {"gemini": "gemini-openai-v1beta", "acme": "acme-openai-v1"}
            for provider, keys in self.creds["upstream"].items():
                for version, plaintext in enumerate(keys, 1):
                    self._store_secret(conn, provider, endpoints[provider], version, plaintext)

    def _store_secret(self, conn, provider, endpoint, version, plaintext, status=None) -> None:
        env = self.policy["environment"]
        context = envelope.aad(env, provider, endpoint, version)
        dek, nonce, ciphertext, tag = envelope.seal(plaintext.encode(), context)
        key = f"projects/{PROJECT}/locations/global/keyRings/dev/cryptoKeys/upstream"
        with self.fakes() as c:
            wrapped = c.post(
                f"/kms/v1/{key}:encrypt",
                json=envelope.kms_body("plaintext", dek, context),
                headers={"Authorization": "Bearer fake-short-lived-token"},
            ).json()["ciphertext"]
        conn.execute(
            "INSERT INTO provider_secrets (id,provider,endpoint_id,version,environment,ciphertext,nonce,tag,"
            "wrapped_dek,kms_key,external_key_name,status,created_by)"
            " VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,'seed')",
            (
                f"{provider}-v{version}",
                provider,
                endpoint,
                version,
                env,
                ciphertext,
                nonce,
                tag,
                base64.b64decode(wrapped),
                key,
                self.key_name(provider, version),
                status or ("active" if version == 1 else "staged"),
            ),
        )

    # ---- 程序 ----
    def _tls(self, prefix: str, cn: str, ca: str) -> dict:
        d = self.root / "pki"
        return {
            f"{prefix}_CERT": str(d / f"{cn}.crt"),
            f"{prefix}_KEY": str(d / f"{cn}.key"),
            f"{prefix}_CA": str(d / f"{ca}-ca.crt"),
        }

    def _spec(self, name: str) -> tuple[str, dict]:
        p, d = self.ports, self.root
        policy = {
            "POLICY_PATH": str(d / "policy" / "security_policy.yaml"),
            "POLICY_PUBLIC_KEY": str(d / "policy.pub"),
        }
        admin_url = f"https://localhost:{p['admin']}"
        sock = str(d / "run" / "proxy.sock")
        return {
            "fakes": (
                "llm_gateway.devtools.fakes",
                {"FAKES_CONFIG": str(d / "fakes.json"), "PORT": str(p["fakes"])},
            ),
            "authorization": (
                "llm_gateway.authz",
                policy
                | {
                    "DATABASE_DSN": self.dsn("gw_authz") if self.owner_dsn else "",
                    "DATA_PORT": str(p["data"]),
                    "ADMIN_PORT": str(p["admin"]),
                    "LOCAL_LOGIN": "enabled",
                    "AUDIT_EXPORT_DIR": str(d / "audit-export"),
                }
                | self._tls("DATA_TLS", "authorization", "data")
                | self._tls("ADMIN_TLS", "authorization-admin", "admin"),
            ),
            "monitor": (
                "llm_gateway.monitor",
                policy
                | {
                    "DATABASE_DSN": self.dsn("gw_monitor") if self.owner_dsn else "",
                    "MONITOR_CONFIG": str(d / "monitor.yaml"),
                    "CONTROL_URL": admin_url,
                }
                | self._tls("CONTROL_TLS", "monitor", "admin"),
            ),
            "breaker": (
                "llm_gateway.breaker",
                policy
                | {
                    "DATABASE_DSN": self.dsn("gw_breaker") if self.owner_dsn else "",
                    "BREAKER_CONFIG": str(d / "breaker.yaml"),
                },
            ),
            "proxy": (
                "llm_gateway.proxy",
                {
                    "ENDPOINTS_PATH": str(d / "endpoints.yaml"),
                    "CONTROL_URL": f"https://localhost:{p['data']}",
                    "SECURE_MEMORY": "required" if sys.platform == "linux" else "best_effort",
                }
                | (
                    {"PROXY_SOCKET": sock, "ALLOWED_PEER_UIDS": str(os.getuid())}
                    if self.uds
                    else {"PROXY_PORT": str(p["proxy"])}
                )
                | self._tls("CONTROL_TLS", "credential-proxy", "data"),
            ),
            "gateway": (
                "llm_gateway.gateway",
                {"PORT": str(p["gateway"])}
                | ({"PROXY_SOCKET": sock} if self.uds else {"PROXY_URL": f"http://127.0.0.1:{p['proxy']}"}),
            ),
            "console": (
                "llm_gateway.console",
                {
                    "CONTROL_URL": admin_url,
                    "PORT": str(p["console"]),
                    "GATEWAY_PUBLIC_URL": f"{self.gateway_url}/v1",
                    "LOCAL_LOGIN": "enabled",
                }
                | self._tls("CONTROL_TLS", "console", "admin"),
            ),
        }[name]

    def start(self, name: str, wait: bool = True, **extra) -> None:
        module, env = self._spec(name)
        if name == "proxy" and self.uds:
            (self.root / "run").mkdir(exist_ok=True)
            (self.root / "run" / "proxy.sock").unlink(missing_ok=True)
        logs = self.root / "logs"
        logs.mkdir(exist_ok=True)
        base = {k: v for k, v in os.environ.items() if not k.startswith(("OIDC_", "GATEWAY_"))}
        full = base | {"GATEWAY_ENV": self.policy["environment"], "PYTHONUTF8": "1"} | env | self.env | extra
        self.started[name] = datetime.now(UTC)
        with (logs / f"{name}.log").open("ab") as log:
            flags = subprocess.CREATE_NEW_PROCESS_GROUP if sys.platform == "win32" else 0
            self.procs[name] = subprocess.Popen(
                [sys.executable, "-m", module],
                env=full,
                stdout=log,
                stderr=log,
                stdin=subprocess.DEVNULL,
                creationflags=flags,
            )
        if wait:
            self.wait_ready(name)

    def wait_ready(self, name: str, timeout: float = 40) -> None:
        key = {"authorization": "admin"}.get(name, name)
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if self.procs[name].poll() is not None:
                raise RuntimeError(f"{name} 啟動失敗：\n{self.log(name)[-2000:]}")
            if name in ("monitor", "breaker"):
                with psycopg.connect(self.owner_dsn) as c:
                    if c.execute(
                        # 只認這次啟動後的定期回報，避免快速重啟時誤用上一輪的紀錄
                        "SELECT 1 FROM heartbeats WHERE component=%s AND at > %s",
                        (name, self.started[name]),
                    ).fetchone():
                        return
            elif name == "proxy" and self.uds:
                if (self.root / "run" / "proxy.sock").exists():
                    return
            else:
                with socket.socket() as s:
                    s.settimeout(0.5)
                    if s.connect_ex(("127.0.0.1", self.ports[key])) == 0:
                        return
            time.sleep(0.1)
        raise RuntimeError(f"{name} 未在時限內就緒：\n{self.log(name)[-2000:]}")

    def stop(self, name: str, kill: bool = False) -> None:
        p = self.procs.pop(name, None)
        if p is None or p.poll() is not None:
            return
        if kill or sys.platform == "win32":
            p.kill()
        else:
            p.terminate()
        try:
            p.wait(12)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait(5)

    def up(self, catalog_data: dict | None = None) -> DevStack:
        try:
            self.prepare(catalog_data)
            if "fakes" not in self.procs:
                self.start("fakes")
            self.start("authorization")
            for n in ("monitor", "breaker", "proxy", "gateway", "console"):
                self.start(n, wait=False)
            for n in ("monitor", "breaker", "proxy", "gateway", "console"):
                self.wait_ready(n)
        except BaseException:
            self.down()
            raise
        return self

    def down(self) -> None:
        for n in ("gateway", "proxy", "console", "monitor", "breaker", "authorization", "fakes"):
            self.stop(n)
        if self.broker:
            self.broker.close()
            self.broker = None
        if self.pg:
            self.pg.cleanup()
            self.pg = None

    # ---- 工具 ----
    @property
    def gateway_url(self) -> str:
        return f"http://127.0.0.1:{self.ports['gateway']}"

    @property
    def console_url(self) -> str:
        return f"http://localhost:{self.ports['console']}"

    def log(self, name: str) -> str:
        f = self.root / "logs" / f"{name}.log"
        return f.read_text(encoding="utf-8", errors="replace") if f.exists() else ""

    def fakes(self) -> httpx.Client:
        ctx = ssl.create_default_context(cafile=str(self.root / "pki" / "fakes-ca.crt"))
        return httpx.Client(base_url=self.fakes_url, verify=ctx, trust_env=False, timeout=30)

    def totp(self, user: str, offset: int = 0) -> str:
        return totp(self.creds["users"][user]["totp"], int(time.time()) // 30 + offset)


def load_gcp(config: Path) -> gcp_tools.Settings:
    if not config.exists():
        raise SystemExit("請先執行 uv run llmgw-dev gcp --project <專案 ID> 完成設定。")
    s = gcp_tools.Settings.load(config)
    if not (s.model and s.input_price and s.output_price):
        raise SystemExit(
            "缺少測試模型或費率，請以 llmgw-dev gcp --model … --input-price … --output-price … 補上。"
        )
    return s


def configure_gcp(a, config: Path) -> None:
    names = gcp_tools.Settings.__dataclass_fields__.keys() - {"fx"}
    changes = {k: getattr(a, k) for k in names}
    try:
        if a.fx:
            changes["fx"] = dict(x.split("=", 1) for x in a.fx)
        s = gcp_tools.Settings.update(config, changes)
        gcp_tools.gcloud_token(s)
    except (ValueError, RuntimeError) as exc:
        raise SystemExit(str(exc)) from None
    broker = gcp_tools.TokenBroker(lambda: gcp_tools.gcloud_token(s))
    try:
        gcp_tools.report(s, broker.url, labels.source_error)
    finally:
        broker.close()


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--dir", type=Path, default=Path(".dev"))
    sub = p.add_subparsers(dest="cmd", required=True)
    u = sub.add_parser("up")
    u.add_argument("--gcp", action="store_true", help="改接真實 Gemini 與帳單（會產生費用）")
    u.add_argument("--new-key", action="store_true", help="重新輸入 Gemini API 金鑰")
    g = sub.add_parser("gcp", help="設定並檢查真實 GCP；設定會累積，之後只需補上缺少的欄位")
    for name, help_ in (
        ("--project", "呼叫 Gemini 的 GCP 專案 ID"),
        ("--query-project", "執行帳單查詢的專案，預設同 --project"),
        ("--billing-view", "帳單檢視表：專案.資料集.檢視表"),
        ("--billing-service-id", "帳單中 Gemini 的服務 ID"),
        ("--bigquery-location", "資料集位置，例如 asia-east1；US／EU 可省略"),
        ("--model", "測試用的 Gemini 模型 ID"),
        ("--input-price", "官方輸入費率，美元／每百萬 Token"),
        ("--output-price", "官方輸出費率，美元／每百萬 Token"),
        ("--account", "gcloud 帳號，預設為目前使用中的帳號"),
        ("--impersonate", "改用此唯讀服務帳號的身分"),
    ):
        g.add_argument(name, help=help_)
    g.add_argument("--inference-method", dest="inference_methods", action="append", help="可重複")
    g.add_argument("--sku-id", dest="sku_ids", action="append", help="可重複")
    g.add_argument("--fx", action="append", help="帳單幣別換算美元，例如 TWD=0.03，可重複")
    s = sub.add_parser("totp")
    s.add_argument("user", choices=USERS)
    s.add_argument("--gcp", action="store_true", help="查詢 up --gcp 環境的驗證碼")
    a = p.parse_args()
    config = a.dir / "gcp.yaml"
    if a.cmd == "gcp":
        return configure_gcp(a, config)
    settings = None
    if a.gcp:
        a.dir = a.dir / "gcp"
        if a.cmd == "up":
            settings = load_gcp(config)
    if a.cmd == "totp":
        creds = json.loads((a.dir / "credentials.json").read_text(encoding="utf-8"))
        print(totp(creds["users"][a.user]["totp"], int(time.time()) // 30))
        return
    ports = {"gateway": 8000, "console": 8080, "proxy": 8001, "data": 8443, "admin": 8444, "fakes": 9443}
    stack = DevStack(
        a.dir.resolve(),
        ports,
        gcp=settings,
        ask_key=lambda: getpass.getpass("Gemini API 金鑰（輸入不會顯示，請用限額的測試金鑰）："),
        new_key=a.new_key,
    )
    for n, port in ports.items():
        with socket.socket() as sock:
            if sock.connect_ex(("127.0.0.1", port)) == 0:
                raise SystemExit(f"連接埠 {port}（{n}）已被占用。")
    if settings:
        print(f"注意：將連線真實 GCP 專案 {settings.project}，每次呼叫都會計費（上限每日 US$1、每月 US$5）。")
        print("KMS 為本機模擬，能讀取本機資料夾的人就能還原金鑰，請勿使用正式金鑰。")
    print("啟動中……")
    stack.up()
    print(
        f"\n模型 API  {stack.gateway_url}/v1\n管理介面  {stack.console_url}\n\n本機測試帳號（密碼僅存在 {a.dir}）："
    )
    for u, c in stack.creds["users"].items():
        print(f"  {u:9} {c['password']:18} 角色：{', '.join(USERS[u][0])}")
    flag = " --gcp" if settings else ""
    print(f"\n驗證碼：uv run llmgw-dev totp <帳號>{flag}\n按 Ctrl+C 停止。")
    try:
        for name in ("SIGTERM", "SIGBREAK"):  # SIGBREAK 只存在於 Windows
            if hasattr(signal, name):
                signal.signal(getattr(signal, name), signal.default_int_handler)
        while True:
            time.sleep(1)
            for n, proc in stack.procs.items():
                if proc.poll() is not None:
                    raise SystemExit(f"{n} 已停止，請查看 {stack.root / 'logs' / (n + '.log')}")
    except KeyboardInterrupt:
        pass
    finally:
        stack.down()


if __name__ == "__main__":
    main()
