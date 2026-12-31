"""Google 端唯讀資料來源。直接使用 REST，避免 SDK 的隱性重試與分頁。"""

from __future__ import annotations

import ssl
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from decimal import Decimal, InvalidOperation
from urllib.parse import urlsplit

import httpx

METRIC = "serviceruntime.googleapis.com/api/request_count"


class SourceError(Exception):
    """unknown=True 表示可能已計費，預留必須保留。"""

    def __init__(self, code: str, unknown: bool = False):
        super().__init__(code)
        self.code, self.unknown = code, unknown


@dataclass(frozen=True)
class GoogleConfig:
    provider: str
    project_id: str
    monitoring_url: str
    bigquery_url: str
    token_url: str
    billing_view: str
    billing_service_id: str
    query_project: str
    inference_methods: tuple[str, ...]
    fx_to_usd_micro: dict[str, int]
    ca_file: str | None = None
    # 資料集不在 US／EU 多區域時必填，否則 BigQuery 會回報找不到檢視表
    bigquery_location: str | None = None

    @classmethod
    def load(cls, data: dict, production: bool = False) -> GoogleConfig:
        if production:
            optional = {"ca_file", "bigquery_location"}
            bad = sorted(
                k
                for k in cls.__dataclass_fields__.keys() - optional
                if not data.get(k) or "CHANGE_ME" in str(data[k])
            )
            if bad:
                raise ValueError(f"monitor config incomplete: {', '.join(bad)}")
        return cls(**(data | {"inference_methods": tuple(data["inference_methods"])}))

    def public(self) -> dict:
        """可顯示於管理介面的設定；不含權杖端點。"""
        hosts = [urlsplit(u).hostname or "" for u in (self.monitoring_url, self.bigquery_url)]
        return {
            "provider": self.provider,
            "project_id": self.project_id,
            "query_project": self.query_project,
            "billing_view": self.billing_view,
            "billing_service_id": self.billing_service_id,
            "bigquery_location": self.bigquery_location,
            "inference_methods": list(self.inference_methods),
            "currencies": sorted(self.fx_to_usd_micro),
            "simulated": not all(h.endswith(".googleapis.com") for h in hosts),
        }


@dataclass(frozen=True)
class UsageSample:
    counts: dict[datetime, int]
    series: int
    complete: bool


@dataclass(frozen=True)
class BillingRow:
    window_start: datetime
    project_id: str
    service_id: str
    sku_id: str
    currency: str
    cost: Decimal
    credits: Decimal
    export_time: datetime


def _time(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


class GoogleSource:
    def __init__(self, cfg: GoogleConfig):
        self.cfg = cfg
        self.http = httpx.Client(
            verify=ssl.create_default_context(cafile=cfg.ca_file),
            timeout=15,
            trust_env=False,
            follow_redirects=False,
        )

    def _headers(self) -> dict:
        try:
            r = self.http.get(self.cfg.token_url, headers={"Metadata-Flavor": "Google"})
            r.raise_for_status()
            return {"Authorization": f"Bearer {r.json()['access_token']}"}
        except (httpx.HTTPError, KeyError, ValueError):
            raise SourceError("identity_unavailable") from None

    def request_counts(self, start: datetime, end: datetime, max_series: int) -> UsageSample:
        """單次讀取一頁；有下一頁就標記不完整，不追加查詢。"""
        headers = self._headers()
        params = {
            "filter": f'metric.type="{METRIC}"'
            ' AND resource.type="consumed_api"'
            ' AND resource.labels.service="generativelanguage.googleapis.com"',
            "interval.startTime": start.isoformat(),
            "interval.endTime": end.isoformat(),
            "aggregation.alignmentPeriod": "60s",
            "aggregation.perSeriesAligner": "ALIGN_SUM",
            "pageSize": str(max_series),
        }
        try:
            r = self.http.get(
                f"{self.cfg.monitoring_url}/v3/projects/{self.cfg.project_id}/timeSeries",
                params=params,
                headers=headers,
            )
            r.raise_for_status()
            data = r.json()
            counts: dict[datetime, int] = {}
            series = data.get("timeSeries", [])
            for s in series:
                if s["resource"]["labels"].get("method") not in self.cfg.inference_methods:
                    continue
                for p in s["points"]:
                    # 對齊後的點以結束時間標記，換算為時窗起點
                    w = _time(p["interval"]["endTime"]).replace(second=0, microsecond=0) - timedelta(
                        minutes=1
                    )
                    counts[w] = counts.get(w, 0) + int(p["value"]["int64Value"])
            partial = bool(data.get("nextPageToken") or data.get("executionErrors"))
            return UsageSample(counts, len(series), not partial)
        except httpx.HTTPStatusError as exc:
            raise SourceError(f"http_{exc.response.status_code}") from None
        except (httpx.HTTPError, KeyError, ValueError, TypeError):
            raise SourceError("monitoring_unavailable", unknown=True) from None

    def check(self, since: datetime) -> list[dict]:
        """連線測試：只用不計費的操作（讀指標定義與 BigQuery dry run）。"""
        steps = []

        def step(name: str, fn) -> bool:
            try:
                fn()
                steps.append({"step": name, "ok": True, "code": None})
            except SourceError as exc:
                steps.append({"step": name, "ok": False, "code": exc.code})
            return steps[-1]["ok"]

        def billing():
            if not self.cfg.billing_view:
                raise SourceError("not_configured")
            self.estimate_bytes(since)

        if step("identity", self._headers):
            step("monitoring", self._metric_descriptor)
            step("billing", billing)
        else:
            steps += [{"step": n, "ok": False, "code": "skipped"} for n in ("monitoring", "billing")]
        return steps

    def _metric_descriptor(self) -> None:
        headers = self._headers()
        url = f"{self.cfg.monitoring_url}/v3/projects/{self.cfg.project_id}/metricDescriptors/{METRIC}"
        try:
            self.http.get(url, headers=headers).raise_for_status()
        except httpx.HTTPStatusError as exc:
            raise SourceError(f"http_{exc.response.status_code}") from None
        except httpx.HTTPError:
            raise SourceError("monitoring_unavailable") from None

    def _sql(self) -> str:
        # partition_time 由授權檢視表以 _PARTITIONTIME 別名提供。先在每列內加總 credits，避免 UNNEST 展開後重複累加 cost
        return (
            "SELECT TIMESTAMP_TRUNC(usage_start_time, HOUR) AS window_start, project.id AS project_id,"  # noqa: S608 - 檢視表名稱來自受控設定
            " service.id AS service_id, sku.id AS sku_id, currency, SUM(CAST(cost AS NUMERIC)) AS cost,"
            " SUM((SELECT IFNULL(SUM(CAST(c.amount AS NUMERIC)), 0) FROM UNNEST(credits) c)) AS credits,"
            " MAX(export_time) AS export_time"
            f" FROM `{self.cfg.billing_view}`"
            " WHERE partition_time >= TIMESTAMP_TRUNC(@since, DAY) AND usage_start_time >= @since"
            " AND project.id = @project AND service.id = @service"
            " GROUP BY 1, 2, 3, 4, 5 ORDER BY 1"
        )

    def _query(self, since: datetime, **extra) -> dict:
        def param(name, type_, value):
            return {"name": name, "parameterType": {"type": type_}, "parameterValue": {"value": value}}

        body = {
            "query": self._sql(),
            "useLegacySql": False,
            "parameterMode": "NAMED",
            "queryParameters": [
                param("since", "TIMESTAMP", since.isoformat()),
                param("project", "STRING", self.cfg.project_id),
                param("service", "STRING", self.cfg.billing_service_id),
            ],
            "maxResults": 10_000,
            "timeoutMs": 10_000,
            **({"location": self.cfg.bigquery_location} if self.cfg.bigquery_location else {}),
            **extra,
        }
        r = self.http.post(
            f"{self.cfg.bigquery_url}/bigquery/v2/projects/{self.cfg.query_project}/queries",
            json=body,
            headers=self._headers(),
        )
        r.raise_for_status()
        return r.json()

    def estimate_bytes(self, since: datetime) -> int:
        try:
            return int(self._query(since, dryRun=True)["totalBytesProcessed"])
        except httpx.HTTPStatusError as exc:
            raise SourceError(f"http_{exc.response.status_code}") from None
        except (httpx.HTTPError, KeyError, ValueError):
            raise SourceError("billing_unavailable") from None

    def billing(self, since: datetime, max_bytes: int, job_id: str) -> tuple[list[BillingRow], int]:
        try:
            data = self._query(
                since, maximumBytesBilled=str(max_bytes), requestId=job_id, useQueryCache=False
            )
        except httpx.HTTPStatusError as exc:
            raise SourceError(f"http_{exc.response.status_code}", unknown=True) from None
        except (httpx.HTTPError, ValueError):
            raise SourceError("billing_unavailable", unknown=True) from None
        if not data.get("jobComplete") or data.get("pageToken"):
            raise SourceError("billing_incomplete", unknown=True)
        try:
            names = [f["name"] for f in data["schema"]["fields"]]
            rows = []
            for raw in data.get("rows", []):
                v = dict(zip(names, (c["v"] for c in raw["f"]), strict=True))
                rows.append(
                    BillingRow(
                        datetime.fromtimestamp(float(v["window_start"]), UTC),
                        v["project_id"],
                        v["service_id"],
                        v["sku_id"],
                        v["currency"],
                        Decimal(v["cost"]),
                        Decimal(v["credits"] or 0),
                        datetime.fromtimestamp(float(v["export_time"]), UTC),
                    )
                )
            return rows, int(data.get("totalBytesBilled") or data["totalBytesProcessed"])
        except (KeyError, ValueError, TypeError, InvalidOperation):
            raise SourceError("billing_schema_mismatch", unknown=True) from None
