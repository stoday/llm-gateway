"""常駐背景服務的執行緒迴圈與存活檔案。"""

from __future__ import annotations

import signal
import threading
import time
from pathlib import Path

from . import log


def run_loops(component: str, loops: list[tuple[str, float, object]], alive: Path | None = None) -> None:
    stop = threading.Event()
    for s in (signal.SIGTERM, signal.SIGINT):
        signal.signal(s, lambda *_: stop.set())

    def run(name, interval, fn):
        while not stop.is_set():
            started = time.monotonic()
            try:
                fn()
                if alive:
                    alive.touch()
            except Exception as exc:  # noqa: BLE001 - 單次失敗不得終止監控；僅記錄類型
                log.event(component, "loop_error", job=name, error=type(exc).__name__)
            stop.wait(max(0.05, interval - (time.monotonic() - started)))

    threads = [threading.Thread(target=run, args=item, daemon=True) for item in loops]
    for t in threads:
        t.start()
    while not stop.wait(0.5):
        pass
    for t in threads:
        t.join(3)
