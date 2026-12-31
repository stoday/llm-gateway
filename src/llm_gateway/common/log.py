"""結構化日誌：只接受白名單純量，從不記錄例外內文、標頭或請求內容（PRD 4.2）。"""

from __future__ import annotations

import json
import sys
from datetime import UTC, datetime


def event(component: str, name: str, **fields) -> None:
    safe = {k: v for k, v in fields.items() if isinstance(v, (str, int, float, bool)) or v is None}
    line = {"ts": datetime.now(UTC).isoformat(timespec="milliseconds"), "component": component, "event": name}
    print(json.dumps(line | safe, ensure_ascii=False), file=sys.stderr, flush=True)
