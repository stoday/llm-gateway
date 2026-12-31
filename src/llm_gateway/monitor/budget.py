"""監控系統自己的費用上限（PRD 5.5）。每個付費操作送出前先在同一交易預留最高成本。"""

from __future__ import annotations

from datetime import datetime, timedelta

from ..common.db import new_id
from ..common.money import day_and_month
from ..policy import Monitoring

TIB = 1 << 40


def series_cost(m: Monitoring, series: int) -> int:
    return -(-series * m.monitoring_microusd_per_1000_series // 1000)


def bytes_cost(m: Monitoring, n: int) -> int:
    return -(-n * m.bigquery_microusd_per_tib // TIB)


class Denied(Exception):
    """kind: duplicate | rate | units | budget"""

    def __init__(self, kind: str, retry_at: datetime | None = None):
        super().__init__(kind)
        self.kind = kind
        self.retry_at = retry_at


class MonitoringBudget:
    def __init__(self, pool, now):
        self.pool, self.now = pool, now

    @staticmethod
    def _row(conn, period: str) -> dict:
        conn.execute("INSERT INTO monitoring_budget (period) VALUES (%s) ON CONFLICT DO NOTHING", (period,))
        return conn.execute(
            "SELECT * FROM monitoring_budget WHERE period=%s FOR UPDATE", (period,)
        ).fetchone()

    def _check(self, conn, m: Monitoring, tz: str, kind: str, cost: int, units: int, essential: bool, now):
        day, month = day_and_month(now, tz)
        d, mo = self._row(conn, day), self._row(conn, month)
        share = 100 if essential else 100 - m.essential_reserve_pct
        for row, cap in ((d, m.daily_microusd), (mo, m.monthly_microusd)):
            if (row["settled"] + row["reserved"] + cost) * 100 > cap * share:
                raise Denied("budget")
        column, cap = (
            ("series", m.monitoring_series_per_month)
            if kind == "external_usage"
            else ("bigquery_bytes", m.bigquery_bytes_per_month)
        )
        if mo[column] + units > cap:
            raise Denied("units")
        return day, month, column

    def affordable(self, m: Monitoring, tz: str, cost: int, units: int) -> bool:
        """下一次必要外部檢查是否仍付得起。"""
        try:
            with self.pool.connection() as conn:
                self._check(conn, m, tz, "external_usage", cost, units, True, self.now())
            return True
        except Denied:
            return False

    def reserve(
        self, m: Monitoring, tz: str, kind: str, window_key: str, cost: int, units: int, essential: bool
    ) -> str:
        now = self.now()
        window, limit = (
            (timedelta(seconds=60), m.monitoring_reads_per_minute)
            if kind == "external_usage"
            else (timedelta(minutes=60), m.bigquery_jobs_per_hour)
        )
        with self.pool.connection() as conn:
            conn.execute("SELECT pg_advisory_xact_lock(727002)")
            if conn.execute(
                "SELECT 1 FROM monitoring_jobs WHERE kind=%s AND window_key=%s", (kind, window_key)
            ).fetchone():
                raise Denied("duplicate")
            recent = conn.execute(
                "SELECT created_at FROM monitoring_jobs WHERE kind=%s AND created_at > %s"
                " ORDER BY created_at DESC LIMIT %s",
                (kind, now - window, limit),
            ).fetchall()
            if len(recent) >= limit:
                raise Denied("rate", recent[-1]["created_at"] + window)
            day, month, column = self._check(conn, m, tz, kind, cost, units, essential, now)
            job = new_id("job")
            conn.execute(
                "INSERT INTO monitoring_jobs (id,kind,window_key,day,month,attempts,state,reserved,reserved_units,"
                "pricing_version,created_at) VALUES (%s,%s,%s,%s,%s,1,'reserved',%s,%s,%s,%s)",
                (job, kind, window_key, day, month, cost, units, m.pricing_version, now),
            )
            conn.execute(
                f"UPDATE monitoring_budget SET reserved=reserved+%s, {column}={column}+%s WHERE period IN (%s,%s)",  # noqa: S608
                (cost, units, day, month),
            )
            return job

    def settle(
        self, job_id: str, state: str, cost: int | None = None, units: int | None = None, detail=""
    ) -> None:
        """state='unknown' 時保留預留，不得當成零元。"""
        with self.pool.connection() as conn:
            j = conn.execute("SELECT * FROM monitoring_jobs WHERE id=%s FOR UPDATE", (job_id,)).fetchone()
            if j["state"] not in ("reserved", "unknown"):
                return
            if state != "unknown":
                column = "series" if j["kind"] == "external_usage" else "bigquery_bytes"
                conn.execute(
                    f"UPDATE monitoring_budget SET reserved=reserved-%s, settled=settled+%s, {column}={column}-%s"  # noqa: S608
                    " WHERE period IN (%s,%s)",
                    (j["reserved"], cost, j["reserved_units"] - units, j["day"], j["month"]),
                )
            conn.execute(
                "UPDATE monitoring_jobs SET state=%s, settled=%s, used_units=%s, detail=%s, finished_at=%s WHERE id=%s",
                (state, cost, units, detail, self.now(), job_id),
            )
