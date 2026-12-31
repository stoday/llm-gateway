"""用戶端聊天契約（PRD 3.1）。A 與 B 各自獨立呼叫，C 不信任任一方的結論。"""

from __future__ import annotations

import math
from dataclasses import dataclass

from . import strict_json
from .errors import GatewayError

ALLOWED = {
    "model",
    "messages",
    "max_completion_tokens",
    "max_tokens",
    "stream",
    "stream_options",
    "temperature",
    "n",
}
# 每則訊息的角色標記與分隔符的保守 Token 上界
MESSAGE_OVERHEAD_TOKENS = 16
REQUEST_OVERHEAD_TOKENS = 32


@dataclass(frozen=True)
class ChatRequest:
    model: str
    messages: tuple[tuple[str, str], ...]
    max_output: int | None
    stream: bool
    include_usage: bool
    temperature: float | None

    @property
    def input_token_upper_bound(self) -> int:
        """每個 Token 至少對應一個 UTF-8 位元組，因此位元組數是保守上界。"""
        size = sum(len(c.encode("utf-8")) for _, c in self.messages)
        return size + MESSAGE_OVERHEAD_TOKENS * len(self.messages) + REQUEST_OVERHEAD_TOKENS

    def message_dicts(self) -> list[dict]:
        return [{"role": r, "content": c} for r, c in self.messages]


def bad(message: str, param: str | None = None, code: str = "invalid_request") -> GatewayError:
    return GatewayError(400, code, message, param)


def _positive_int(v, name: str) -> int:
    if type(v) is not int or v <= 0:
        raise bad("必須為正整數。", name)
    return v


def _parse_messages(raw) -> tuple[tuple[str, str], ...]:
    if not isinstance(raw, list) or not raw:
        raise bad("messages 必須為非空陣列。", "messages")
    out = []
    for i, m in enumerate(raw):
        where = f"messages[{i}]"
        if not isinstance(m, dict):
            raise bad("訊息必須為物件。", where)
        if set(m) - {"role", "content"}:
            raise bad("訊息含有不支援的欄位。", where, "unsupported_parameter")
        role, content = m.get("role"), m.get("content")
        if not isinstance(content, str):
            raise bad("首版只接受字串 content。", f"{where}.content")
        try:
            content.encode("utf-8")
        except UnicodeEncodeError:
            raise bad("content 含有無效的 Unicode。", f"{where}.content") from None
        if role not in ("system", "user", "assistant"):
            raise bad("不支援的訊息角色。", f"{where}.role")
        if role == "system" and i != 0:
            raise bad("system 訊息只能出現在開頭。", f"{where}.role")
        out.append((role, content))
    if out[-1][0] != "user":
        raise bad("最後一則訊息必須為 user。", "messages")
    return tuple(out)


def parse(raw: bytes, max_bytes: int) -> ChatRequest:
    if len(raw) > max_bytes:
        raise GatewayError(413, "request_too_large", "請求內容超過大小上限。")
    try:
        body = strict_json.loads(raw)
    except strict_json.StrictJSONError:
        raise bad("請求不是有效的 JSON，或含有重複欄位。", code="invalid_json") from None
    if not isinstance(body, dict):
        raise bad("請求必須為 JSON 物件。", code="invalid_json")
    unknown = sorted(set(body) - ALLOWED)
    if unknown:
        name = unknown[0][:64]
        raise bad("不支援的參數。", name, "unsupported_parameter")

    model = body.get("model")
    if not isinstance(model, str) or not 0 < len(model) <= 128:
        raise bad("model 為必填字串。", "model")
    messages = _parse_messages(body.get("messages"))

    if "max_tokens" in body and "max_completion_tokens" in body:
        raise bad("max_tokens 與 max_completion_tokens 只能擇一。", "max_tokens")
    max_output = None
    for key in ("max_completion_tokens", "max_tokens"):
        if key in body:
            max_output = _positive_int(body[key], key)

    stream = body.get("stream", False)
    if type(stream) is not bool:
        raise bad("stream 必須為布林值。", "stream")
    include_usage = False
    if "stream_options" in body:
        opts = body["stream_options"]
        if not stream:
            raise bad("只有串流可設定 stream_options。", "stream_options")
        if not isinstance(opts, dict) or set(opts) - {"include_usage"}:
            raise bad("stream_options 只支援 include_usage。", "stream_options", "unsupported_parameter")
        include_usage = opts.get("include_usage", False)
        if type(include_usage) is not bool:
            raise bad("include_usage 必須為布林值。", "stream_options.include_usage")

    temperature = None
    if "temperature" in body:
        t = body["temperature"]
        if type(t) not in (int, float) or not math.isfinite(t) or not 0 <= t <= 2:
            raise bad("temperature 必須為 0 至 2 的數值。", "temperature")
        temperature = float(t)
    if "n" in body and not (type(body["n"]) is int and body["n"] == 1):
        raise bad("n 只允許為 1。", "n")
    return ChatRequest(model, messages, max_output, stream, include_usage, temperature)
