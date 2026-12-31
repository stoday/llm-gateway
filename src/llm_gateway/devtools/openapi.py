"""匯出 OpenAPI：python -m llm_gateway.devtools.openapi docs/openapi"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from types import SimpleNamespace

import httpx

from ..authz.app import admin_app, data_app
from ..gateway.app import create_app

TEXT = {"type": "string"}
LIMIT = {"type": "integer", "minimum": 1}
CHAT = {
    "type": "object",
    "additionalProperties": False,
    "required": ["model", "messages"],
    "properties": {
        "model": TEXT | {"description": "授權的模型別名"},
        "messages": {
            "type": "array",
            "minItems": 1,
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": ["role", "content"],
                "properties": {"role": {"enum": ["system", "user", "assistant"]}, "content": TEXT},
            },
        },
        "stream": {"type": "boolean", "default": False},
        "stream_options": {
            "type": "object",
            "additionalProperties": False,
            "properties": {"include_usage": {"type": "boolean"}},
        },
        "max_tokens": LIMIT,
        "max_completion_tokens": LIMIT | {"description": "與 max_tokens 擇一"},
        "n": {"const": 1},
        "temperature": {"type": "number", "description": "僅限已驗證支援的模型"},
    },
}
ERROR = {
    "type": "object",
    "properties": {
        "error": {
            "type": "object",
            "required": ["message", "type", "param", "code"],
            "properties": {
                "message": TEXT,
                "type": TEXT,
                "code": TEXT,
                "param": {"type": ["string", "null"]},
            },
        }
    },
}


def main() -> None:
    out = Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)
    spec = create_app(httpx.AsyncClient(), per_minute=1).openapi()
    spec["components"] = {
        "securitySchemes": {"virtualKey": {"type": "http", "scheme": "bearer"}},
        "schemas": {"ChatRequest": CHAT, "Error": ERROR},
    }
    spec["security"] = [{"virtualKey": []}]
    chat = spec["paths"]["/v1/chat/completions"]["post"]
    chat["requestBody"] = {
        "required": True,
        "content": {"application/json": {"schema": {"$ref": "#/components/schemas/ChatRequest"}}},
    }
    error = {"application/json": {"schema": {"$ref": "#/components/schemas/Error"}}}
    chat["responses"] = {
        "200": {
            "description": "JSON；stream=true 時為 SSE",
            "content": {"application/json": {}, "text/event-stream": {}},
        }
    } | {
        str(c): {"description": "見錯誤代碼", "content": error}
        for c in (400, 401, 403, 409, 413, 429, 502, 503, 504)
    }
    specs = {
        "gateway": spec,
        "authorization-data": data_app(None).openapi(),
        "authorization-admin": admin_app(SimpleNamespace(identity=None)).openapi(),
    }
    for name, s in specs.items():
        s["info"] = {"title": name, "version": "0.1.0"}
        text = json.dumps(s, ensure_ascii=False, indent=1) + "\n"
        (out / f"{name}.json").write_text(text, encoding="utf-8", newline="\n")
        print(name, len(s["paths"]), "paths")


if __name__ == "__main__":
    main()
