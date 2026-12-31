"""共用測試環境：真實 PostgreSQL（各測試使用獨立資料庫）、簽署政策與可控時鐘。"""

from __future__ import annotations

import copy
import os
import time
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import psycopg
import pytest
import yaml

from llm_gateway.authz import catalog
from llm_gateway.authz.app import build
from llm_gateway.authz.identity import Session
from llm_gateway.authz.service import AuthorizeIn, PresendIn, RedeemIn, SettleIn, Usage, cost_bound
from llm_gateway.common.db import migrate, pool
from llm_gateway.devtools.stack import DevStack, default_catalog, default_policy
from llm_gateway.policy import PolicyStore
from llm_gateway.policy_tool import keygen, sign

BASE = datetime(2026, 12, 29, 4, 0, 30, tzinfo=UTC)
FP = "a" * 64


def _dsn(server: str, db: str) -> str:
    head, sep, query = server.partition("?")
    return head.rsplit("/", 1)[0] + f"/{db}" + sep + query


def pytest_configure(config):
    """只有主控程序啟動並擁有 PostgreSQL；xdist worker 透過環境變數取得連線字串。

    設定 TEST_PG_URI 可改用既有的測試叢集（需超級使用者）。
    """
    if hasattr(config, "workerinput") or config.option.collectonly or "TEST_PG_TEMPLATE" in os.environ:
        return
    uri = os.environ.get("TEST_PG_URI")
    if uri is None:
        import pixeltable_pgserver

        data = Path(config.rootpath) / ".dev" / "test-pg"
        data.parent.mkdir(exist_ok=True)
        config._pg = pixeltable_pgserver.get_server(data, cleanup_mode="stop")
        uri = config._pg.get_uri()
        # 僅限用完即丟的測試叢集：不等待磁碟落盤
        with psycopg.connect(uri, autocommit=True) as c:
            for name in ("fsync", "full_page_writes", "synchronous_commit"):
                c.execute(f"ALTER SYSTEM SET {name} = off")
            c.execute("SELECT pg_reload_conf()")
    template = f"gwt_template_{uuid.uuid4().hex[:8]}"
    with psycopg.connect(uri, autocommit=True) as c:
        c.execute(f"CREATE DATABASE {template}")
    migrate(_dsn(uri, template))
    os.environ |= {"TEST_PG_ADMIN": uri, "TEST_PG_TEMPLATE": template}
    config._pg_template = (uri, template)


def pytest_unconfigure(config):
    if not hasattr(config, "_pg_template"):
        return
    uri, template = config._pg_template
    with psycopg.connect(uri, autocommit=True) as c:
        names = c.execute(
            "SELECT datname FROM pg_database WHERE datname LIKE %s", (f"{template}%",)
        ).fetchall()
        for (name,) in names:
            c.execute(f'DROP DATABASE "{name}" WITH (FORCE)')
    if hasattr(config, "_pg"):
        config._pg.cleanup()


@pytest.fixture(scope="session")
def new_db():
    uri, template = os.environ["TEST_PG_ADMIN"], os.environ["TEST_PG_TEMPLATE"]

    def make() -> str:
        name = f"{template}_{uuid.uuid4().hex[:10]}"
        with psycopg.connect(uri, autocommit=True) as c:
            for attempt in range(50):
                try:
                    c.execute(f"CREATE DATABASE {name} TEMPLATE {template}")
                    break
                except psycopg.errors.ObjectInUse:  # 其他 worker 正在複製樣板
                    if attempt == 49:
                        raise
                    time.sleep(0.1)
        return _dsn(uri, name)

    return make


def role_dsn(owner: str, role: str) -> str:
    return owner.replace("postgres:", f"{role}:", 1).replace("//postgres@", f"//{role}@", 1)


class Env:
    """C 的服務層與可控時鐘；外部呼叫由測試直接扮演 B、D。"""

    def __init__(self, tmp: Path, dsn: str):
        self.tmp, self.dsn, self.t = tmp, dsn, BASE
        keygen(tmp / "sign.key", tmp / "pub.pem", None)
        self.policy_data = default_policy() | {
            "issued_at": (BASE - timedelta(days=40)).isoformat(),
            "expires_at": (BASE + timedelta(days=60)).isoformat(),
        }
        self.publish()
        self.store = self.new_store()
        with psycopg.connect(dsn) as c:
            data = default_catalog()
            data["users"] = [
                {"username": u, "roles": ["observer"], "projects": ["*"]}
                for u in ("manager", "reviewer", "operator", "reviewer2")
            ]
            catalog.apply(c, data)
            for p, e, v, s in (
                ("gemini", "gemini-openai-v1beta", 1, "active"),
                ("gemini", "gemini-openai-v1beta", 2, "staged"),
                ("acme", "acme-openai-v1", 1, "active"),
            ):
                c.execute(
                    "INSERT INTO provider_secrets (id,provider,endpoint_id,version,environment,ciphertext,nonce,tag,"
                    "wrapped_dek,kms_key,external_key_name,status,created_by)"
                    " VALUES (%s,%s,%s,%s,'development','\\x01',%s,%s,%s,'k',%s,%s,'t')",
                    (f"{p}-v{v}", p, e, v, os.urandom(12), bytes(16), os.urandom(8), f"keys/{p}-v{v}", s),
                )
        self.pool = pool(role_dsn(dsn, "gw_authz"), 25)
        self.svc, self.ctl = build(self.pool, self.store, lambda: self.t)
        self.beat()
        self.n = 0

    def new_store(self) -> PolicyStore:
        store = PolicyStore(self.tmp / "p.yaml", self.tmp / "pub.pem", "development", False)
        store._now = lambda: self.t
        return store

    def publish(self, **changes) -> None:
        self.policy_data |= copy.deepcopy(changes)
        (self.tmp / "p.yaml").write_text(yaml.safe_dump(self.policy_data), encoding="utf-8")
        sign(self.tmp / "p.yaml", self.tmp / "sign.key", None)

    def bump(self, **changes) -> None:
        self.publish(version=self.policy_data["version"] + 1, **changes)

    def tick(self, seconds: float = 0, beat: bool = True, **kw) -> None:
        self.t += timedelta(seconds=seconds, **kw)
        if beat:
            self.beat()

    def beat(self, **detail) -> None:
        policy, digest = self.store.current()
        base = {"external_ok": True, "budget_ok": True, "external_status": "ok"}
        self.ctl.heartbeat("monitor", policy.version, digest, base | detail)

    def consume(self) -> None:
        self.sql("UPDATE outbox_events SET consumed_at=now() WHERE consumed_at IS NULL")

    def sql(self, query: str, *args):
        with psycopg.connect(self.dsn, row_factory=psycopg.rows.dict_row) as c:
            cur = c.execute(query, args)
            return cur.fetchall() if cur.description else None

    def user(self, name: str, *roles: str, projects=("*",)) -> Session:
        return Session(name, frozenset(roles), frozenset(projects), "csrf", self.t, True)

    def key(self, project="research", **kw) -> str:
        s = self.user("manager", "project_admin")
        return self.ctl.issue_key(s, project, "tester", 30, **kw)["virtual_key"]

    def request(self, key: str, alias="chat-standard", tokens=100, out=1000, **over) -> AuthorizeIn:
        self.n += 1
        r = next(x for x in self.svc.routes() if x["alias"] == alias)
        binding = {k: r[k] for k in ROUTE_KEYS}
        data = binding | {
            "request_id": f"req_{uuid.uuid4().hex}",
            "virtual_key": key,
            "alias": alias,
            "alias_version": r["version"],
            "fingerprint": FP,
            "input_token_bound": tokens,
            "max_output": out,
            "cost_bound_microusd": cost_bound(
                r | {"input_microusd_per_m": r["input_microusd_per_m"]},
                tokens,
                out,
                r["reasoning_token_bound"],
            ),
        }
        return AuthorizeIn(**(data | over))

    def redeem_in(self, req: AuthorizeIn, ticket: str, **over) -> RedeemIn:
        data = {
            k: getattr(req, k) for k in (*ROUTE_KEYS, "request_id", "alias", "alias_version", "max_output")
        }
        return RedeemIn(**(data | {"ticket": ticket, "fingerprint": FP, "worker_instance": "w1"} | over))

    def sent(self, key: str, **kw) -> AuthorizeIn:
        """走完預留、核銷與送出許可。"""
        req = self.request(key, **kw)
        ticket = self.svc.authorize(req)["ticket"]
        self.svc.redeem(self.redeem_in(req, ticket))
        self.svc.presend(PresendIn(request_id=req.request_id, worker_instance="w1"))
        return req

    def settle(self, req, outcome="completed", reason="stop", p=100, c=100) -> dict:
        usage = usage_of(p, c) if outcome == "completed" else None
        return self.svc.settle(
            SettleIn(request_id=req.request_id, outcome=outcome, reason=reason, usage=usage)
        )

    def counters(self, scope="project", sid="research") -> tuple[int, int]:
        r = self.sql(
            "SELECT settled, reserved FROM budget_counters WHERE scope_type=%s AND scope_id=%s AND length(period)=10",
            scope,
            sid,
        )
        return (sum(x["settled"] for x in r), sum(x["reserved"] for x in r))


ROUTE_KEYS = (
    "provider profile_version endpoint_id adapter_type adapter_version model_id price_version".split()
)


def usage_of(p, c) -> Usage:
    return Usage(prompt_tokens=p, completion_tokens=c, total_tokens=p + c, billable_output_tokens=c)


@pytest.fixture(scope="session")
def worker_db(new_db):
    return new_db()


def wipe(dsn: str) -> None:
    """清空所有資料列；replica 模式略過外鍵與追加式觸發器，僅超級使用者可用。"""
    with psycopg.connect(dsn) as c:
        c.execute("SET LOCAL session_replication_role = replica")
        names = c.execute(
            "SELECT tablename FROM pg_tables WHERE schemaname='public' AND tablename<>'schema_migrations'"
        ).fetchall()
        c.execute(";".join(f'DELETE FROM "{n}"' for (n,) in names))


@pytest.fixture
def env(tmp_path, worker_db):
    wipe(worker_db)
    e = Env(tmp_path, worker_db)
    yield e
    e.pool.close()


@pytest.fixture(scope="module")
def stack(tmp_path_factory, new_db):
    """完整程序堆疊；每個測試模組一套。"""
    s = DevStack(
        tmp_path_factory.mktemp("stack"), owner_dsn=new_db(), env={"ENTRY_REQUESTS_PER_MINUTE": "100000"}
    )
    s.up()
    yield s
    s.down()
