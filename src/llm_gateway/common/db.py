"""PostgreSQL 連線池與遷移。"""

from __future__ import annotations

import os
import secrets
from importlib import resources

import psycopg
from psycopg import sql
from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool


def pool(dsn: str, max_size: int = 10) -> ConnectionPool:
    return ConnectionPool(
        dsn,
        min_size=1,
        max_size=max_size,
        timeout=5,
        open=True,
        kwargs={
            "row_factory": dict_row,
            "options": "-c statement_timeout=5000 -c lock_timeout=4000 -c timezone=UTC",
        },
    )


def new_id(prefix: str) -> str:
    return f"{prefix}_{secrets.token_hex(12)}"


def migrate(dsn: str, passwords: dict[str, str] | None = None) -> list[str]:
    done = []
    with psycopg.connect(dsn) as conn:
        conn.execute("SELECT pg_advisory_xact_lock(727001)")
        conn.execute("CREATE TABLE IF NOT EXISTS schema_migrations (name text PRIMARY KEY)")
        applied = {r[0] for r in conn.execute("SELECT name FROM schema_migrations")}
        root = resources.files("llm_gateway.authz") / "migrations"
        for f in sorted(root.iterdir(), key=lambda p: p.name):
            if f.name.endswith(".sql") and f.name not in applied:
                conn.execute(f.read_text(encoding="utf-8"))
                conn.execute("INSERT INTO schema_migrations VALUES (%s)", (f.name,))
                done.append(f.name)
        for role, pw in (passwords or {}).items():
            conn.execute(sql.SQL("ALTER ROLE {} PASSWORD {}").format(sql.Identifier(role), sql.Literal(pw)))
    return done


def read_secret(name: str) -> str:
    """優先讀取 <NAME>_FILE（Compose secret），避免秘密出現在環境變數。"""
    path = os.environ.get(f"{name}_FILE")
    if path:
        with open(path, encoding="utf-8") as f:
            return f.read().strip()
    return os.environ[name]


if __name__ == "__main__":
    pw = {
        role: read_secret(f"{role.upper()}_PASSWORD")
        for role in ("gw_authz", "gw_monitor", "gw_breaker")
        if f"{role.upper()}_PASSWORD_FILE" in os.environ
    }
    print("已套用遷移：", migrate(read_secret("DATABASE_OWNER_DSN"), pw) or "無")
