"""共用 OpenAI 相容轉接器（PRD 3.2）。

只處理協定差異：不解密、不查價、不扣款、不重試。新增相容供應商只改能力表與端點設定。
"""

from __future__ import annotations

from ..common import strict_json

ADAPTER_TYPE = "openai_compatible"
ADAPTER_VERSION = 1
FINISH = {"stop": "stop", "length": "length", "content_filter": "content_filter"}


class AdapterError(Exception):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


class UnsupportedFeature(AdapterError):
    def __init__(self, param: str):
        super().__init__("unsupported_parameter")
        self.param = param


def build_request(
    capabilities: dict, model_id: str, messages: list[dict], max_output: int, stream: bool, temperature
) -> dict:
    """能力表未驗證的功能一律拒絕，不靜默丟棄。"""
    limit_field = capabilities.get("output_limit_field")
    if limit_field not in ("max_tokens", "max_completion_tokens"):
        raise AdapterError("route_not_ready")
    if messages[0]["role"] == "system" and not capabilities.get("system_role"):
        raise UnsupportedFeature("messages[0].role")
    body = {"model": model_id, "messages": messages, limit_field: max_output, "stream": stream}
    if stream:
        if not capabilities.get("stream"):
            raise UnsupportedFeature("stream")
        if capabilities.get("stream_usage"):
            body["stream_options"] = {"include_usage": True}
    if temperature is not None:
        bounds = capabilities.get("temperature")
        if not bounds or not bounds[0] <= temperature <= bounds[1]:
            raise UnsupportedFeature("temperature")
        body["temperature"] = temperature
    return body


def fingerprint(endpoint_id: str, body: dict) -> str:
    return strict_json.fingerprint({"endpoint_id": endpoint_id, "adapter": ADAPTER_VERSION, "body": body})


def _count(v) -> int:
    if type(v) is not int or v < 0:
        raise ValueError
    return v


def normalize_usage(raw) -> dict | None:
    """缺漏或矛盾時回傳 None（待對帳），不虛構數值。

    部分供應商把思考 Token 只計入 total_tokens，因此輸出計費量取兩種算法的較大值。
    """
    if not isinstance(raw, dict):
        return None
    try:
        p, c, t = (_count(raw.get(k)) for k in ("prompt_tokens", "completion_tokens", "total_tokens"))
        details = raw.get("prompt_tokens_details") or {}
        cached = _count(details.get("cached_tokens") or 0)
    except (ValueError, AttributeError):
        return None
    if t < p + c or cached > p:
        return None
    return {
        "prompt_tokens": p,
        "completion_tokens": c,
        "total_tokens": t,
        "cached_tokens": cached,
        "billable_output_tokens": max(c, t - p),
    }


def _finish(value) -> str | None:
    if value is None:
        return None
    if value not in FINISH:
        raise AdapterError("upstream_unexpected_finish")
    return FINISH[value]


def _single_choice(obj: dict) -> dict | None:
    choices = obj.get("choices")
    if choices in (None, []):
        return None
    if not isinstance(choices, list) or len(choices) != 1 or not isinstance(choices[0], dict):
        raise AdapterError("upstream_invalid_response")
    return choices[0]


def _text(value) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        raise AdapterError("upstream_invalid_response")
    return value


def _object(raw) -> dict:
    try:
        obj = strict_json.loads(raw)
    except strict_json.StrictJSONError:
        raise AdapterError("upstream_invalid_response") from None
    if not isinstance(obj, dict) or "error" in obj:
        raise AdapterError("upstream_error")
    return obj


def parse_response(raw: bytes) -> tuple[str, str, dict | None]:
    obj = _object(raw)
    choice = _single_choice(obj)
    message = choice.get("message") if choice else None
    if not isinstance(message, dict):
        raise AdapterError("upstream_invalid_response")
    finish = _finish(choice.get("finish_reason"))
    if finish is None:
        raise AdapterError("upstream_invalid_response")
    return _text(message.get("content")), finish, normalize_usage(obj.get("usage"))


def parse_event(data: str) -> tuple[str, str | None, dict | None]:
    """解析一個 SSE data 事件（不含 [DONE]），回傳 (文字, 結束原因, 用量)。"""
    obj = _object(data)
    choice = _single_choice(obj)
    usage = normalize_usage(obj.get("usage"))
    if choice is None:
        return "", None, usage
    delta = choice.get("delta") or {}
    if not isinstance(delta, dict):
        raise AdapterError("upstream_invalid_response")
    return _text(delta.get("content")), _finish(choice.get("finish_reason")), usage
