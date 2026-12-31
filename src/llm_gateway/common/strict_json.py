"""拒絕重複鍵、NaN 與過深巢狀的 JSON 解析，以及指紋用的標準化序列化。"""

from __future__ import annotations

import hashlib
import json


class StrictJSONError(ValueError):
    pass


def _no_dupes(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise StrictJSONError("duplicate key")
        out[k] = v
    return out


def _no_const(_):
    raise StrictJSONError("non-finite number")


def loads(raw: bytes | str):
    try:
        if isinstance(raw, (bytes, bytearray)):
            raw = bytes(raw).decode("utf-8")
        return json.loads(raw, object_pairs_hook=_no_dupes, parse_constant=_no_const)
    except StrictJSONError:
        raise
    except (ValueError, RecursionError) as exc:
        raise StrictJSONError("invalid json") from exc


def canonical(obj) -> bytes:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode(
        "utf-8"
    )


def fingerprint(obj) -> str:
    return hashlib.sha256(canonical(obj)).hexdigest()
