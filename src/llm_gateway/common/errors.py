"""對外錯誤契約（PRD 3.3）：穩定代碼、類型、欄位與簡短訊息，不回顯請求內容。"""

from __future__ import annotations

_TYPES = {
    400: "invalid_request_error",
    401: "authentication_error",
    403: "permission_error",
    404: "not_found_error",
    409: "conflict_error",
    413: "invalid_request_error",
    429: "rate_limit_error",
    502: "upstream_error",
    503: "service_unavailable_error",
    504: "timeout_error",
}


class GatewayError(Exception):
    def __init__(self, status: int, code: str, message: str, param: str | None = None):
        super().__init__(code)
        self.status = status
        self.code = code
        self.message = message
        self.param = param

    def body(self) -> dict:
        return {
            "error": {
                "message": self.message,
                "type": _TYPES.get(self.status, "api_error"),
                "param": self.param,
                "code": self.code,
            }
        }

    @classmethod
    def from_body(cls, status: int, body: object) -> GatewayError:
        err = body.get("error") if isinstance(body, dict) else None
        if not isinstance(err, dict) or not isinstance(err.get("code"), str):
            return control_unavailable()
        return cls(status, err["code"], str(err.get("message", "")), err.get("param"))


def control_unavailable() -> GatewayError:
    return GatewayError(503, "control_unavailable", "授權服務暫時不可用，請求未送出。")
