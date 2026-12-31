"""唯讀、簽署的硬性安全政策（PRD 2.1、2.2）。

C、D、E 各自載入驗證。任何缺檔、簽章錯誤、過期、舊版、重複鍵、未知欄位或空值都會關閉付費路徑。
"""

from __future__ import annotations

import base64
import hashlib
import os
import stat
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Literal

import yaml
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, ValidationError, model_validator

Pos = Annotated[int, Field(gt=0, strict=True)]
Pct = Annotated[int, Field(gt=0, le=100, strict=True)]


class PolicyError(Exception):
    """code 可安全寫入日誌與告警。"""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


class M(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Limits(M):
    """同一計量範圍的硬上限；金額單位為微美元。"""

    per_minute_microusd: Pos
    five_minute_microusd: Pos
    hourly_microusd: Pos
    daily_microusd: Pos
    monthly_microusd: Pos
    requests_per_minute: Pos
    tokens_per_minute: Pos
    concurrency: Pos


class ApprovedModel(M):
    provider: str
    endpoint_id: str
    model_id: str
    max_output_tokens: Pos


class RequestLimits(M):
    max_request_bytes: Pos
    max_input_tokens: Pos
    max_output_tokens: Pos
    max_cost_microusd: Pos
    ticket_ttl_seconds: Annotated[int, Field(gt=0, le=60, strict=True)]
    total_timeout_seconds: Annotated[int, Field(gt=0, le=600, strict=True)]


class Anomaly(M):
    daily_notify_pct: Pct
    five_minute_suspend_pct: Pct
    event_lag_alert_seconds: Pos
    event_lag_deny_seconds: Pos
    heartbeat_deny_seconds: Pos
    auto_revoke_on_external_use: Annotated[bool, Field(strict=True)]
    clock_skew_seconds: Pos


class Monitoring(M):
    pricing_version: str
    daily_microusd: Pos
    monthly_microusd: Pos
    essential_reserve_pct: Pct
    notify_pct: Pct
    monitoring_reads_per_minute: Pos
    monitoring_series_per_month: Pos
    monitoring_series_per_read: Pos
    monitoring_microusd_per_1000_series: Pos
    bigquery_jobs_per_hour: Pos
    bigquery_bytes_per_job: Pos
    bigquery_bytes_per_month: Pos
    bigquery_microusd_per_tib: Pos
    max_retries: Annotated[int, Field(ge=0, le=3, strict=True)]
    external_freshness_seconds: Pos
    reconcile_tolerance_microusd: Pos
    reconcile_tolerance_pct: Pct
    reconcile_pending_hours: Pos


class SecurityPolicy(M):
    schema_version: Literal[1]
    version: Pos
    environment: str
    issued_at: AwareDatetime
    expires_at: AwareDatetime
    currency: Literal["USD"]
    timezone: str
    request: RequestLimits
    global_limits: Limits
    provider_limits: Limits
    project_limits: Limits
    credential_limits: Limits
    project_overrides: dict[str, Limits]
    approved_models: Annotated[list[ApprovedModel], Field(min_length=1)]
    anomaly: Anomaly
    monitoring: Monitoring

    @model_validator(mode="after")
    def _window(self):
        if self.expires_at <= self.issued_at:
            raise ValueError("expires_at must be after issued_at")
        return self

    def project_hard(self, project_id: str) -> Limits:
        """專案覆寫只能更嚴：與預設逐欄取最小值。"""
        override = self.project_overrides.get(project_id)
        return merge_limits(self.project_limits, override) if override else self.project_limits

    def approved(self, provider: str, endpoint_id: str, model_id: str) -> ApprovedModel | None:
        for m in self.approved_models:
            if (m.provider, m.endpoint_id, m.model_id) == (provider, endpoint_id, model_id):
                return m
        return None


def merge_limits(a: Limits, b: Limits | dict) -> Limits:
    other = b if isinstance(b, dict) else b.model_dump()
    merged = a.model_dump()
    for k, v in other.items():
        if v is not None:
            merged[k] = min(merged[k], v)
    return Limits(**merged)


class _StrictLoader(yaml.SafeLoader):
    pass


def _mapping(loader, node, deep=False):
    out = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=True)
        if key in out:
            raise PolicyError("policy_duplicate_key")
        out[key] = loader.construct_object(value_node, deep=True)
    return out


_StrictLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _mapping)


def _reject_null(value) -> None:
    if value is None:
        raise PolicyError("policy_null_value")
    for v in value.values() if isinstance(value, dict) else value if isinstance(value, list) else ():
        _reject_null(v)


def parse_policy(raw: bytes) -> SecurityPolicy:
    try:
        data = yaml.load(raw.decode("utf-8"), _StrictLoader)  # noqa: S506 - SafeLoader 子類別
        _reject_null(data)
        return SecurityPolicy.model_validate(data)
    except PolicyError:
        raise
    except (yaml.YAMLError, UnicodeDecodeError, ValidationError, TypeError):
        raise PolicyError("policy_invalid") from None


def check_permissions(path: Path) -> None:
    """正式環境：政策檔與所有上層路徑皆須 root 持有且執行帳號不可寫，禁止符號連結。"""
    for p in (path, *path.parents):
        st = os.lstat(p)
        if stat.S_ISLNK(st.st_mode):
            raise PolicyError("policy_symlink")
        if st.st_uid != 0 or st.st_mode & 0o022:
            raise PolicyError("policy_permissions")
        if hasattr(os, "listxattr") and "system.posix_acl_access" in os.listxattr(p):
            raise PolicyError("policy_acl")
    if stat.S_IMODE(os.lstat(path).st_mode) != 0o444 or stat.S_IMODE(os.lstat(path.parent).st_mode) != 0o755:
        raise PolicyError("policy_permissions")
    if os.geteuid() == 0 or os.access(path, os.W_OK) or os.access(path.parent, os.W_OK):
        raise PolicyError("policy_writable")


class PolicyStore:
    """每次 current() 都重讀檔案並比對摘要；內容改變才重新驗章與解析。"""

    def __init__(self, path: Path, public_key: Path, environment: str, strict_permissions: bool):
        self.path = Path(path)
        self._key = load_pem_public_key(Path(public_key).read_bytes())
        self._environment = environment
        self._strict = strict_permissions
        self._lock = threading.Lock()
        self._digest: str | None = None
        self._policy: SecurityPolicy | None = None
        self._min_version = 0
        self._now = lambda: datetime.now(UTC)

    def require_at_least(self, version: int) -> None:
        self._min_version = max(self._min_version, version)

    def current(self) -> tuple[SecurityPolicy, str]:
        with self._lock:
            try:
                if self._strict:
                    check_permissions(self.path)
                raw = self.path.read_bytes()
                sig = self.path.with_name(self.path.name + ".sig").read_bytes()
            except OSError:
                raise PolicyError("policy_missing") from None
            digest = hashlib.sha256(raw + b"\0" + sig).hexdigest()
            if digest != self._digest:
                try:
                    self._key.verify(base64.b64decode(sig, validate=False), raw)
                except (InvalidSignature, ValueError):
                    raise PolicyError("policy_signature_invalid") from None
                policy = parse_policy(raw)
                if policy.environment != self._environment:
                    raise PolicyError("policy_environment_mismatch")
                if policy.version < self._min_version or (
                    self._policy and policy.version == self._policy.version
                ):
                    raise PolicyError("policy_rollback")
                self._policy, self._digest = policy, digest
                self._min_version = policy.version
            now = self._now()
            if not self._policy.issued_at <= now < self._policy.expires_at:
                raise PolicyError("policy_expired")
            return self._policy, digest

    @classmethod
    def from_env(cls) -> PolicyStore:
        env = os.environ.get("GATEWAY_ENV", "production")
        return cls(
            Path(os.environ["POLICY_PATH"]),
            Path(os.environ["POLICY_PUBLIC_KEY"]),
            env,
            strict_permissions=env == "production",
        )
