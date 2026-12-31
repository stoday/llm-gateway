"""受控發布流程使用的目錄匯入：專案、使用者、價目、供應商能力表與別名版本。

需要資料庫擁有者身分，服務執行角色無此權限。已存在的版本不可覆寫；切換別名須走雙人覆核。
"""

from __future__ import annotations

import sys
from pathlib import Path

import psycopg
import yaml
from psycopg.types.json import Jsonb

from ..common.db import read_secret

ORDER = ("projects", "users", "prices", "provider_profiles", "model_aliases", "project_settings")
KEYS = {
    "projects": ("id",),
    "users": ("username",),
    "prices": ("version",),
    "provider_profiles": ("provider", "version"),
    "model_aliases": ("alias", "version"),
    "project_settings": ("project_id", "version"),
}
COLUMNS = {
    "projects": {"id", "name"},
    "users": {"username", "password_hash", "totp_secret", "oidc_subject", "roles", "projects", "disabled"},
    "prices": {
        "version",
        "provider",
        "model_id",
        "input_microusd_per_m",
        "output_microusd_per_m",
        "cached_input_microusd_per_m",
        "sku_ids",
        "effective_at",
    },
    "provider_profiles": {
        "provider",
        "version",
        "endpoint_id",
        "adapter_type",
        "adapter_version",
        "capabilities",
        "verification",
        "verification_report",
        "native_approval",
    },
    "model_aliases": {
        "alias",
        "version",
        "provider",
        "profile_version",
        "model_id",
        "default_max_output",
        "max_output",
        "reasoning_token_bound",
        "price_version",
    },
    "project_settings": {
        "project_id",
        "version",
        "allowed_aliases",
        "hourly_microusd",
        "daily_microusd",
        "monthly_microusd",
        "requests_per_minute",
        "concurrency",
    },
}


def apply(conn, data: dict, actor: str = "catalog") -> dict[str, int]:
    if set(data) - set(ORDER):
        raise ValueError("unknown catalog section")
    added = {}
    for table in ORDER:
        for item in data.get(table, []):
            if set(item) - COLUMNS[table]:
                raise ValueError(f"unknown column in {table}")
            row = {k: Jsonb(v) if isinstance(v, dict) else v for k, v in item.items()}
            if table == "project_settings":
                row["updated_by"] = actor
            cols = ", ".join(row)
            marks = ", ".join(f"%({c})s" for c in row)
            keys = ", ".join(KEYS[table])
            done = conn.execute(
                f"INSERT INTO {table} ({cols}) VALUES ({marks}) ON CONFLICT ({keys}) DO NOTHING RETURNING 1",  # noqa: S608
                row,
            ).fetchone()
            added[table] = added.get(table, 0) + bool(done)
            if table == "model_aliases":
                # 只有全新的別名會直接啟用；既有別名的新版本維持待切換
                conn.execute(
                    "INSERT INTO active_aliases (alias, version, activated_by) VALUES (%s,%s,%s)"
                    " ON CONFLICT DO NOTHING",
                    (item["alias"], item["version"], actor),
                )
    conn.execute(
        "INSERT INTO audit_log (at, actor, action, result, after) VALUES (now(), %s, 'catalog_applied', 'ok', %s)",
        (actor, Jsonb(added)),
    )
    return added


if __name__ == "__main__":
    with psycopg.connect(read_secret("DATABASE_OWNER_DSN")) as c:
        print(apply(c, yaml.safe_load(Path(sys.argv[1]).read_text(encoding="utf-8"))))
