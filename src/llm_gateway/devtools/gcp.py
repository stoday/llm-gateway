"""讓本機環境改接真實的 Gemini、Cloud Monitoring 與 BigQuery 帳單，供小額試點使用。

權杖由 gcloud 即時取得，只存在記憶體。設定檔不含任何秘密。KMS 與金鑰撤銷仍為本機模擬。
"""

from __future__ import annotations

import hashlib
import json
import re
import secrets
import shutil
import subprocess
import threading
import time
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime, timedelta
from decimal import Decimal, InvalidOperation
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import httpx
import yaml

from ..monitor.sources import METRIC, GoogleConfig, GoogleSource, SourceError

GEMINI_URL = "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions"
MONITORING_URL = "https://monitoring.googleapis.com"
BIGQUERY_URL = "https://bigquery.googleapis.com"
CA_FILE: str | None = None
MAX_BYTES = 128 << 20
LIMITS = {
    "per_minute_microusd": 200_000,
    "five_minute_microusd": 300_000,
    "hourly_microusd": 500_000,
    "daily_microusd": 1_000_000,
    "monthly_microusd": 5_000_000,
    "requests_per_minute": 30,
    "tokens_per_minute": 500_000,
    "concurrency": 4,
}

_PATTERNS = {
    "project": r"[a-z][a-z0-9-]{4,28}[a-z0-9]",
    "query_project": r"[a-z][a-z0-9-]{4,28}[a-z0-9]",
    "billing_view": r"[A-Za-z0-9-]+\.\w+\.[\w-]+",
    "billing_service_id": r"[0-9A-Z-]+",
    "bigquery_location": r"[A-Za-z0-9-]+",
    "model": r"[\w.-]+",
    "account": r"[\w.+-]+@[\w.-]+",
    "impersonate": r"[\w-]+@[\w.-]+",
}


@dataclass
class Settings:
    project: str
    query_project: str | None = None
    billing_view: str | None = None
    billing_service_id: str | None = None
    bigquery_location: str | None = None
    inference_methods: list[str] = field(default_factory=list)
    sku_ids: list[str] = field(default_factory=list)
    model: str | None = None
    input_price: str | None = None
    output_price: str | None = None
    fx: dict[str, str] = field(default_factory=dict)
    account: str | None = None
    impersonate: str | None = None

    def __post_init__(self):
        for name, pattern in _PATTERNS.items():
            v = getattr(self, name)
            if v is not None and not re.fullmatch(pattern, v):
                raise ValueError(f"{name} 格式錯誤：{v}")
        for name in ("input_price", "output_price"):
            if getattr(self, name) is not None and _micro(getattr(self, name)) <= 0:
                raise ValueError(f"{name} 必須大於 0")
        for code, rate in self.fx.items():
            if not re.fullmatch(r"[A-Z]{3}", code) or _micro(rate) <= 0:
                raise ValueError("匯率格式應為 TWD=0.03")

    @classmethod
    def load(cls, path: Path) -> Settings:
        return cls(**yaml.safe_load(path.read_text(encoding="utf-8")))

    @classmethod
    def update(cls, path: Path, changes: dict) -> Settings:
        """只覆寫這次有指定的欄位。"""
        old = asdict(cls.load(path)) if path.exists() else {}
        merged = old | {k: v for k, v in changes.items() if v is not None}
        if not merged.get("project"):
            raise ValueError("第一次設定必須指定 --project")
        s = cls(**merged)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(yaml.safe_dump(asdict(s), allow_unicode=True, sort_keys=False), encoding="utf-8")
        return s

    def monitor_config(self, token_url: str) -> dict:
        return {
            "provider": "gemini",
            "project_id": self.project,
            "query_project": self.query_project or self.project,
            "monitoring_url": MONITORING_URL,
            "bigquery_url": BIGQUERY_URL,
            "token_url": token_url,
            "billing_view": self.billing_view or "",
            "billing_service_id": self.billing_service_id or "",
            "bigquery_location": self.bigquery_location,
            "inference_methods": self.inference_methods,
            "fx_to_usd_micro": {"USD": 1_000_000} | {k: _micro(v) for k, v in self.fx.items()},
            "ca_file": CA_FILE,
        }

    def policy(self, policy: dict) -> dict:
        """小額試點政策：每日 1 美元、每月 5 美元。本機不連真實撤銷，故不自動撤銷。"""
        endpoint = {"provider": "gemini", "endpoint_id": "gemini-openai-v1beta"}
        return policy | {
            "request": policy["request"] | {"max_cost_microusd": 200_000},
            **{f"{k}_limits": dict(LIMITS) for k in ("global", "provider", "project", "credential")},
            "approved_models": [endpoint | {"model_id": self.model, "max_output_tokens": 4096}],
            "anomaly": policy["anomaly"] | {"auto_revoke_on_external_use": False},
            "monitoring": policy["monitoring"] | {"monitoring_series_per_read": 50},
        }

    def route_id(self) -> str:
        key = json.dumps([self.model, self.input_price, self.output_price])
        return f"{self.model}-{hashlib.sha256(key.encode()).hexdigest()[:8]}"

    def catalog(self, alias_version: int = 1) -> dict:
        since = "2026-01-01T00:00:00+00:00"
        return {
            "projects": [{"id": "research", "name": "GCP 試點"}],
            "prices": [
                {
                    "version": self.route_id(),
                    "provider": "gemini",
                    "model_id": self.model,
                    "input_microusd_per_m": _micro(self.input_price),
                    "output_microusd_per_m": _micro(self.output_price),
                    "sku_ids": self.sku_ids,
                    "effective_at": since,
                }
            ],
            "provider_profiles": [
                {
                    "provider": "gemini",
                    "version": 1,
                    "endpoint_id": "gemini-openai-v1beta",
                    "adapter_version": 1,
                    "verification": "verified",
                    "verification_report": "local-pilot-only",
                    "capabilities": {
                        "output_limit_field": "max_tokens",
                        "stream": True,
                        "stream_usage": True,
                        "system_role": True,
                        "temperature": [0, 2],
                    },
                }
            ],
            "model_aliases": [
                {
                    "alias": "chat-standard",
                    "version": alias_version,
                    "provider": "gemini",
                    "profile_version": 1,
                    "model_id": self.model,
                    "default_max_output": 1024,
                    "max_output": 4096,
                    # 思考 Token 是否受輸出上限約束尚待實測，先保守預留
                    "reasoning_token_bound": 8192,
                    "price_version": self.route_id(),
                }
            ],
            "project_settings": [
                {"project_id": "research", "version": 1, "allowed_aliases": ["chat-standard"]}
            ],
        }


def _micro(value: str) -> int:
    try:
        d = Decimal(value)
        if not d.is_finite():
            raise ValueError("數字格式錯誤")
        return int(d * 1_000_000)
    except InvalidOperation:
        raise ValueError(f"數字格式錯誤：{value}") from None


# ---- 身分 ----
def gcloud_token(s: Settings) -> str:
    exe = shutil.which("gcloud")
    if exe is None:
        raise RuntimeError("找不到 gcloud，請先安裝 Google Cloud CLI。")
    cmd = [exe, "auth", "print-access-token", "--quiet"]
    if s.account:
        cmd.append(f"--account={s.account}")
    if s.impersonate:
        cmd.append(f"--impersonate-service-account={s.impersonate}")
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)
    if r.returncode or not r.stdout.strip():
        lines = r.stderr.strip().splitlines()
        raise RuntimeError("gcloud 無法取得權杖，請先執行 gcloud auth login。" + (lines[-1] if lines else ""))
    return r.stdout.strip()


class TokenBroker:
    """格式同 GCE 中繼資料服務的本機端點。網址含隨機字串，並要求自訂標頭以阻擋瀏覽器跨站讀取。"""

    def __init__(self, fetch, ttl: float = 120):
        self.fetch, self.ttl = fetch, ttl
        self.lock = threading.Lock()
        self.cached: tuple[float, str] | None = None
        path = f"/{secrets.token_urlsafe(24)}/token"
        broker = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                host = self.headers.get("Host", "").partition(":")[0]
                if (
                    self.path != path
                    or host != "127.0.0.1"
                    or self.headers.get("Metadata-Flavor") != "Google"
                ):
                    return self._send(403, {})
                try:
                    self._send(200, {"access_token": broker.token(), "token_type": "Bearer"})
                except Exception:  # noqa: BLE001 - 細節可能含帳號資訊，不回傳
                    self._send(503, {})

            def _send(self, status, body):
                data = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *_):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.url = f"http://127.0.0.1:{self.server.server_port}{path}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def token(self) -> str:
        with self.lock:
            if self.cached is None or time.monotonic() - self.cached[0] > self.ttl:
                self.cached = (time.monotonic(), self.fetch())
            return self.cached[1]

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


# ---- 診斷與探索 ----
class Explorer(GoogleSource):
    """列出實際出現的呼叫方法、服務 ID 與 SKU，協助填寫設定。"""

    def methods(self, hours: int = 24) -> dict[str, int]:
        end = datetime.now(UTC)
        params = {
            "filter": f'metric.type="{METRIC}" AND resource.type="consumed_api"'
            ' AND resource.labels.service="generativelanguage.googleapis.com"',
            "interval.startTime": (end - timedelta(hours=hours)).isoformat(),
            "interval.endTime": end.isoformat(),
            "aggregation.alignmentPeriod": f"{hours * 3600}s",
            "aggregation.perSeriesAligner": "ALIGN_SUM",
            "aggregation.crossSeriesReducer": "REDUCE_SUM",
            "aggregation.groupByFields": "resource.labels.method",
            "pageSize": "100",
        }
        try:
            r = self.http.get(
                f"{self.cfg.monitoring_url}/v3/projects/{self.cfg.project_id}/timeSeries",
                params=params,
                headers=self._headers(),
            )
            r.raise_for_status()
            out: dict[str, int] = {}
            for s in r.json().get("timeSeries", []):
                name = s["resource"]["labels"].get("method", "")
                out[name] = out.get(name, 0) + sum(int(p["value"]["int64Value"]) for p in s["points"])
            return out
        except httpx.HTTPStatusError as exc:
            raise SourceError(f"http_{exc.response.status_code}") from None
        except (httpx.HTTPError, KeyError, ValueError, TypeError):
            raise SourceError("monitoring_unavailable") from None

    def services(self, days: int = 30) -> list[dict]:
        """近期帳單中的服務與 SKU。先 dry run，超過上限不執行。"""
        since = datetime.now(UTC) - timedelta(days=days)
        sql = (
            "SELECT service.id AS service_id, service.description AS service_name, sku.id AS sku_id,"  # noqa: S608 - 名稱已驗證格式
            " sku.description AS sku_name, currency, CAST(SUM(CAST(cost AS NUMERIC)) AS STRING) AS cost,"
            " FORMAT_TIMESTAMP('%Y-%m-%d %H:%M UTC', MAX(export_time)) AS exported"
            f" FROM `{self.cfg.billing_view}`"
            " WHERE partition_time >= TIMESTAMP_TRUNC(@since, DAY) AND project.id = @project"
            " GROUP BY 1, 2, 3, 4, 5 ORDER BY SUM(cost) DESC LIMIT 200"
        )

        def param(name, type_, value):
            return {"name": name, "parameterType": {"type": type_}, "parameterValue": {"value": value}}

        params = [
            param("since", "TIMESTAMP", since.isoformat()),
            param("project", "STRING", self.cfg.project_id),
        ]
        query = {"query": sql, "queryParameters": params}
        try:
            size = int(self._query(since, **query, dryRun=True)["totalBytesProcessed"])
            if size > MAX_BYTES:
                raise SourceError("query_too_large")
            data = self._query(since, **query, maximumBytesBilled=str(MAX_BYTES))
            if not data.get("jobComplete"):
                raise SourceError("billing_incomplete")
            names = [f["name"] for f in data["schema"]["fields"]]
            return [dict(zip(names, (c["v"] for c in r["f"]), strict=True)) for r in data.get("rows", [])]
        except httpx.HTTPStatusError as exc:
            raise SourceError(f"http_{exc.response.status_code}") from None
        except (httpx.HTTPError, KeyError, ValueError, TypeError):
            raise SourceError("billing_unavailable") from None


VIEW_SQL = """  CREATE VIEW `{view}` AS
  SELECT _PARTITIONTIME AS partition_time, usage_start_time, export_time,
         project, service, sku, currency, cost, credits
  FROM `<匯出資料集>.gcp_billing_export_v1_<帳戶 ID>`;"""


def report(s: Settings, token_url: str, explain, out=print) -> bool:
    """逐項檢查並列出下一步；回傳是否已可完整對帳。"""
    src = Explorer(GoogleConfig.load(s.monitor_config(token_url)))
    names = {"identity": "Google 身分", "monitoring": "Cloud Monitoring", "billing": "BigQuery 帳單檢視表"}
    steps = {x["step"]: x for x in src.check(datetime.now(UTC) - timedelta(days=1))}
    for k, x in steps.items():
        out(f"[{'通過' if x['ok'] else '失敗'}] {names[k]}" + ("" if x["ok"] else f"：{explain(x['code'])}"))
    todo: list[str] = []
    if steps["monitoring"]["ok"]:
        try:
            methods = src.methods()
            out("\n近 24 小時的 Gemini API 呼叫方法：" + ("" if methods else "沒有資料"))
            for m, n in sorted(methods.items(), key=lambda x: -x[1]):
                out(f"  {n:>6} 次  {m}{'  ← 已設定' if m in s.inference_methods else ''}")
        except SourceError as exc:
            out(f"\n讀取呼叫方法失敗：{explain(exc.code)}")
    if not s.inference_methods:
        todo.append("送出測試請求後再執行一次，將推論用的方法以 --inference-method 填入")
    if not s.billing_view:
        todo.append("建立帳單檢視表，並以 --billing-view 專案.資料集.檢視表 填入")
    elif steps["billing"]["code"] == "http_404":
        todo.append("確認檢視表已建立，資料集不在 US／EU 時加上 --bigquery-location。建立語法：")
        todo.append(VIEW_SQL.format(view=s.billing_view))
    if steps["billing"]["ok"]:
        try:
            rows = src.services()
            out(f"\n專案 {s.project} 近 30 天的帳單項目：" + ("" if rows else "尚無資料"))
            for r in rows:
                out(
                    f"  {r['service_id']} {r['service_name']}｜SKU {r['sku_id']} {r['sku_name']}｜{r['cost']} {r['currency']}"
                )
            if not rows:
                todo.append("等待帳單匯出（啟用後可能需數小時以上），並確認此專案連結到啟用匯出的付款帳戶")
            missing = sorted({r["currency"] for r in rows} - {"USD", *s.fx})
            if missing:
                todo.append(f"帳單幣別為 {'、'.join(missing)}，請以 --fx {missing[0]}=<換算美元匯率> 填入")
            if rows and not s.sku_ids:
                todo.append("將 Gemini 的 SKU 以 --sku-id 填入（可重複）")
        except SourceError as exc:
            out(f"\n讀取帳單項目失敗：{explain(exc.code)}")
    if not s.billing_service_id:
        todo.append("從帳單項目找出 Gemini 的服務 ID，以 --billing-service-id 填入")
    if not (s.model and s.input_price and s.output_price):
        todo.append("以 --model、--input-price、--output-price 填入測試模型與官方費率（美元／每百萬 Token）")
    ready = not todo and all(x["ok"] for x in steps.values())
    out("\n已可完整對帳。" if ready else "\n接下來：")
    for t in todo:
        out(t if t.startswith("  ") else f"- {t}")
    return ready
