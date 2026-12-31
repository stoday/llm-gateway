"""介面文字。狀態一律附文字，不單靠顏色。"""

from __future__ import annotations

FILTERS = (
    "problem",
    "state",
    "severity",
    "scope",
    "change",
    "recon",
    "external",
    "limit",
    "source_error",
    "action",
    "tone",
    "role",
)

NOTICES = {
    "applied": "變更已生效。",
    "key_limits": "虛擬金鑰額度已更新，立即生效。",
    "proposed": "申請已送出，第二人核准前不會生效。",
    "approved": "已核准並套用變更。",
    "rejected": "已退回申請。",
    "key_revoked": "虛擬金鑰已撤銷。",
    "suspended": "入口已阻擋。這只停止經過 Gateway 的請求，不代表外部盜用已停止。",
    "revocation_queued": "上游撤銷已啟動，請在事件中確認是否已驗證失效。",
    "incident_updated": "事件已更新。",
    "check_queued": "已送出連線測試，數秒後重新整理即可看到結果。",
    "reconcile_queued": "已登記重跑對帳，將在監控預算與每小時上限允許時執行。",
}

_PROBLEM = {
    "monitor_unavailable": "獨立監控失聯",
    "monitor_lagging": "監控處理落後",
    "policy_version_mismatch": "授權與監控的政策版本不一致",
    "global_suspended": "已全面停用",
    "policy_missing": "找不到安全政策檔",
    "policy_signature_invalid": "安全政策簽章無效",
    "policy_expired": "安全政策已過期",
    "policy_rollback": "安全政策版本低於已核准版本",
}
_STATE = {
    "active": "有效",
    "revoked": "已撤銷",
    "expired": "已到期",
    "suspended": "已暫停",
    "staged": "待啟用",
    "retired": "已停用",
    "pending": "待覆核",
    "approved": "已核准",
    "rejected": "已退回",
    "conflict": "版本衝突",
    "open": "未處理",
    "claimed": "處理中",
    "closed": "已結案",
    "verified": "已驗證",
    "unverified": "未驗證",
    "isolated_test": "隔離測試",
    "done": "完成",
    "reserved": "執行中",
    "failed": "失敗",
    "unknown": "結果未知",
    "revocation_pending": "等待撤銷",
    "revocation_revoking": "上游撤銷中",
    "revocation_unknown": "上游撤銷中（結果未知，查詢中）",
    "revocation_verified": "已驗證失效",
    "revocation_failed": "撤銷失敗",
    "revocation_rejected": "撤銷遭拒",
}
_SEVERITY = {"low": "低", "high": "高", "critical": "緊急"}
_SCOPE = {
    "global": "全域",
    "provider": "供應商",
    "project": "專案",
    "credential": "虛擬金鑰",
    "model": "模型",
}
_CHANGE = {
    "quota": "專案額度",
    "alias_switch": "切換模型映射",
    "lift_suspension": "解除停用",
    "resolve_pending": "補登待查用量",
    "activate_secret": "切換上游金鑰版本",
}
_RECON = {
    "match": "一致",
    "pending": "待入帳",
    "unverifiable": "無法驗證",
    "external_higher": "Google 較高（異常）",
    "external_only": "僅 Google 有費用（異常）",
    "external_lower": "Google 較低（待查）",
    "adjacent_shift": "跨時窗位移",
    "unmapped_sku": "含未映射項目（待查）",
    "no_usage": "無用量",
}
_EXTERNAL = {
    "match": "一致",
    "gateway_higher": "Gateway 較高（可能延遲）",
    "external_higher": "Google 較高（異常）",
    "no_sample": "無樣本",
    "incomplete": "資料不完整",
    "ok": "正常",
    "query_failed": "查詢失敗",
    "budget_exhausted": "監控預算不足",
    "stale": "資料過期",
    "unverified": "尚未驗證",
}
_SOURCE_ERROR = {
    "identity_unavailable": "無法取得 Google 身分權杖",
    "http_400": "請求被拒，請檢查專案、檢視表欄位與名稱",
    "http_401": "身分權杖無效或已過期",
    "http_403": "權限不足，或 API 尚未啟用",
    "http_404": "找不到專案或檢視表，也可能是 BigQuery 位置設定不符",
    "http_429": "已達 Google 查詢配額",
    "monitoring_unavailable": "無法連線至 Cloud Monitoring",
    "billing_unavailable": "無法連線至 BigQuery",
    "billing_incomplete": "BigQuery 查詢未在時限內完成",
    "billing_schema_mismatch": "檢視表欄位或格式不符",
    "not_configured": "尚未設定",
    "skipped": "前一步失敗，未測試",
}
_LIMIT = {
    "per_minute_microusd": "每分鐘金額",
    "five_minute_microusd": "五分鐘金額",
    "hourly_microusd": "每小時金額",
    "daily_microusd": "每日金額",
    "monthly_microusd": "每月金額",
    "requests_per_minute": "每分鐘請求數",
    "tokens_per_minute": "每分鐘 Token 數",
    "concurrency": "並行數",
    "allowed_aliases": "可用模型",
}
_ACTION = {"opened": "建立", "claim": "認領", "close": "結案", "comment": "備註"}
_ROLE = {"observer": "觀察者", "project_admin": "專案管理員", "operator": "值班人員", "reviewer": "覆核者"}
_GOOD = {"active", "verified", "match", "approved", "done", "ok", "closed", "revocation_verified"}
_BAD = {
    "critical",
    "external_higher",
    "external_only",
    "failed",
    "query_failed",
    "budget_exhausted",
    "revocation_failed",
    "revocation_rejected",
}
_WARN = {
    "high",
    "pending",
    "suspended",
    "unverifiable",
    "external_lower",
    "unmapped_sku",
    "incomplete",
    "unknown",
    "stale",
    "unverified",
    "conflict",
    "open",
    "revocation_pending",
    "revocation_revoking",
    "revocation_unknown",
}


def _lookup(table: dict):
    return lambda v: table.get(v, v if v is not None else "無資料")


problem = _lookup(_PROBLEM)
state = _lookup(_STATE)
severity = _lookup(_SEVERITY)
scope = _lookup(_SCOPE)
change = _lookup(_CHANGE)
recon = _lookup(_RECON)
external = _lookup(_EXTERNAL)
limit = _lookup(_LIMIT)
source_error = _lookup(_SOURCE_ERROR)
role = _lookup(_ROLE)


def action(v: str) -> str:
    return _ACTION.get(v) or _STATE.get(v, v)


def tone(v: str | None) -> str:
    return "good" if v in _GOOD else "bad" if v in _BAD else "warn" if v in _WARN else "plain"
