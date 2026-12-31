from __future__ import annotations

import os
from pathlib import Path

import yaml

from ..common.db import pool, read_secret
from ..common.loops import run_loops
from ..policy import PolicyStore
from .service import ApiKeysClient, Breaker


def main() -> None:
    cfg = yaml.safe_load(Path(os.environ["BREAKER_CONFIG"]).read_text(encoding="utf-8"))
    breaker = Breaker(
        pool(read_secret("DATABASE_DSN"), 3),
        PolicyStore.from_env(),
        ApiKeysClient(cfg["api_keys_url"], cfg["token_url"], cfg.get("ca_file")),
        cfg["approved_keys"],
    )
    alive = os.environ.get("ALIVE_FILE")
    run_loops(
        "breaker",
        [("heartbeat", 5, breaker.heartbeat), ("revocations", 1, breaker.run_once)],
        Path(alive) if alive else None,
    )


if __name__ == "__main__":
    main()
