from __future__ import annotations

import os
from pathlib import Path

import yaml

from ..common.db import pool, read_secret
from ..common.loops import run_loops
from ..common.server import TLSFiles, client_context
from ..policy import PolicyStore
from .service import ControlClient, Monitor
from .sources import GoogleConfig, GoogleSource


def main() -> None:
    env = os.environ.get
    cfg = GoogleConfig.load(
        yaml.safe_load(Path(os.environ["MONITOR_CONFIG"]).read_text(encoding="utf-8")),
        production=env("GATEWAY_ENV") == "production",
    )
    control = ControlClient(os.environ["CONTROL_URL"], client_context(TLSFiles.from_env("CONTROL_TLS")))
    monitor = Monitor(
        pool(read_secret("DATABASE_DSN"), 6),
        PolicyStore.from_env(),
        control,
        GoogleSource(cfg),
        env("ALERT_WEBHOOK_URL"),
    )
    alive = Path(env("ALIVE_FILE")) if env("ALIVE_FILE") else None
    run_loops(
        "monitor",
        [
            ("heartbeat", 5, monitor.heartbeat),
            ("events", 1, monitor.consume_events),
            ("external", 60.5, monitor.poll_external),
            ("reconcile", 60, monitor.reconcile),
            ("notify", 2, monitor.notify),
            ("checks", 2, monitor.run_checks),
        ],
        alive,
    )


if __name__ == "__main__":
    main()
