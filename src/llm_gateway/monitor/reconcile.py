"""帳務對照的純函式（PRD 5.4）。Δ = Google − Gateway；無資料永遠不是 0。"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from decimal import Decimal

from ..policy import Monitoring
from .sources import BillingRow

HOUR = timedelta(hours=1)


@dataclass
class Window:
    window_start: datetime
    project_id: str
    service_id: str
    currency: str
    gateway: int
    external: int | None = None
    credits: int | None = None
    skus: dict[str, int] = field(default_factory=dict)
    unmapped: list[str] = field(default_factory=list)
    export_time: datetime | None = None
    status: str = ""

    @property
    def delta(self) -> int | None:
        return None if self.external is None else self.external - self.gateway

    @property
    def net(self) -> int | None:
        return None if self.external is None else self.external + (self.credits or 0)


def tolerance(m: Monitoring, gateway: int) -> int:
    return max(m.reconcile_tolerance_microusd, gateway * m.reconcile_tolerance_pct // 100)


def classify(m: Monitoring, gateway: int, external: int | None, age: timedelta) -> str:
    if external is None:
        if gateway == 0:
            return "no_usage"
        return "pending" if age < timedelta(hours=m.reconcile_pending_hours) else "unverifiable"
    delta, tol = external - gateway, tolerance(m, gateway)
    if delta > tol:
        return "external_only" if gateway == 0 else "external_higher"
    if delta < -tol:
        return "external_lower"
    return "match"


def build(
    m: Monitoring,
    now: datetime,
    gateway: dict[datetime, int],
    rows: list[BillingRow],
    known_skus: set[str],
    project_id: str,
    service_id: str,
    fx: dict[str, int],
) -> list[Window]:
    """以小時彙總兩端。幣別先套用核准匯率；未核准幣別標記無法驗證。"""
    grouped: dict[tuple[datetime, str], list[BillingRow]] = defaultdict(list)
    for r in rows:
        if (r.project_id, r.service_id) == (project_id, service_id):
            grouped[(r.window_start, r.currency)].append(r)
    out: dict[datetime, Window] = {}
    unknown: list[Window] = []
    for (start, currency), items in grouped.items():
        rate = fx.get(currency)
        w = Window(start, project_id, service_id, currency, gateway.get(start, 0))
        w.export_time = max(r.export_time for r in items)
        w.unmapped = sorted({r.sku_id for r in items} - known_skus)
        if rate is None:
            w.status = "unverifiable"
            unknown.append(w)
            continue
        w.skus = {}
        for r in items:
            w.skus[r.sku_id] = w.skus.get(r.sku_id, 0) + int(r.cost * rate)
        w.external = int(sum((r.cost for r in items), Decimal(0)) * rate)
        w.credits = int(sum((r.credits for r in items), Decimal(0)) * rate)
        if start in out:  # 同時窗多幣別：折算後合併
            o = out[start]
            o.external += w.external
            o.credits += w.credits
            o.skus = {k: o.skus.get(k, 0) + w.skus.get(k, 0) for k in o.skus | w.skus}
            o.unmapped = sorted({*o.unmapped, *w.unmapped})
            o.export_time = max(o.export_time, w.export_time)
        else:
            w.currency = "USD"
            out[start] = w
    for start, amount in gateway.items():
        if start not in out:
            out[start] = Window(start, project_id, service_id, "USD", amount)
    for start, w in out.items():
        w.status = classify(m, w.gateway, w.external, now - start)
        if w.status == "external_higher" or w.status == "external_only":
            # 跨時窗串流：相鄰三個時窗合計在容忍內即視為位移
            near = [out.get(start + i * HOUR) for i in (-1, 0, 1)]
            g = sum(x.gateway for x in near if x)
            c = sum(x.external or 0 for x in near if x)
            if c - g <= tolerance(m, g):
                w.status = "adjacent_shift"
        if w.unmapped and w.status == "match":
            w.status = "unmapped_sku"
    return sorted([*out.values(), *unknown], key=lambda w: (w.window_start, w.currency))
