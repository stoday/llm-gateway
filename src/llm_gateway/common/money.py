"""金額一律為整數微美元；費率為每百萬 Token 的微美元，計算向上取整。"""

from __future__ import annotations

from datetime import datetime, timedelta
from zoneinfo import ZoneInfo

MICRO = 1_000_000


def token_cost(tokens: int, rate_per_million: int) -> int:
    return -(-tokens * rate_per_million // MICRO)


def day_and_month(now: datetime, tz: str) -> tuple[str, str]:
    local = now.astimezone(ZoneInfo(tz))
    return local.strftime("%Y-%m-%d"), local.strftime("%Y-%m")


def next_day_start(now: datetime, tz: str) -> datetime:
    local = now.astimezone(ZoneInfo(tz))
    return (local + timedelta(days=1)).replace(hour=0, minute=0, second=0, microsecond=0)


def usd(micro: int | None) -> str:
    if micro is None:
        return "無資料"
    sign = "-" if micro < 0 else ""
    text = f"{abs(micro) / MICRO:,.6f}".rstrip("0")
    whole, frac = text.split(".")
    return f"{sign}US${whole}.{frac.ljust(2, '0')}"
