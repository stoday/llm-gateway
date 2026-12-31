"""父子程序間有長度上限的 UTF-8 JSON 訊息；不使用 pickle。"""

from __future__ import annotations

from ..common import strict_json

MAX_START = 4 * 1024 * 1024
MAX_MESSAGE = 256 * 1024
TEXT_CHUNK = 16 * 1024

FIELDS = {
    "ready": set(),
    "presend": set(),
    "open": set(),
    "delta": {"text"},
    "final": {"finish", "usage"},
    "error": {"code", "not_sent"},
}


class ChannelError(Exception):
    pass


def encode(kind: str, request_id: str, seq: int, **fields) -> bytes:
    return strict_json.canonical({"t": kind, "rid": request_id, "seq": seq, **fields})


def decode(raw: bytes, request_id: str, seq: int) -> dict:
    """驗證類型、request_id、順序與欄位白名單。"""
    try:
        msg = strict_json.loads(raw)
        kind = msg["t"]
        ok = msg["rid"] == request_id and msg["seq"] == seq and set(msg) == FIELDS[kind] | {"t", "rid", "seq"}
    except (strict_json.StrictJSONError, KeyError, TypeError):
        raise ChannelError from None
    if not ok:
        raise ChannelError
    return msg
