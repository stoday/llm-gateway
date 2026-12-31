"""真實程序的 API 行為（T01、T03、T04、T17、T18、T34、T35、T37、T39、T41、T42）。"""

import json
import re
import time

import httpx
import openai
import pytest
from e2e import Admin, body, calls, children, client, fake_state, finished, sql, state_of, wait_for


@pytest.fixture(scope="module")
def admin(stack):
    return Admin(stack, "admin")


@pytest.fixture(scope="module")
def key(admin):
    return admin.key()


@pytest.fixture(scope="module")
def api(stack, key):
    with client(stack, key) as c:
        yield c


def test_t34_t35_openai_sdk(stack, key):
    c = openai.OpenAI(base_url=f"{stack.gateway_url}/v1", api_key=key, max_retries=0)
    assert [m.id for m in c.models.list().data] == ["chat-second", "chat-standard"]
    params = dict(model="chat-standard", messages=[{"role": "user", "content": "你好"}])
    r = c.chat.completions.create(**params)
    assert (r.model, r.choices[0].finish_reason, r.choices[0].message.role) == (
        "chat-standard",
        "stop",
        "assistant",
    )
    assert r.choices[0].message.content == "您好，這是gemini的合成回應。" and r.usage.total_tokens == 7
    chunks = list(c.chat.completions.create(**params, stream=True, stream_options={"include_usage": True}))
    assert (
        "".join(x.choices[0].delta.content or "" for x in chunks if x.choices) == r.choices[0].message.content
    )
    assert chunks[-1].choices == [] and chunks[-1].usage.total_tokens == 7
    assert len({(x.id, x.created, x.model) for x in chunks}) == 1
    chunks = list(c.chat.completions.create(**params, stream=True))
    assert (
        all(x.choices and x.usage is None for x in chunks) and chunks[-1].choices[0].finish_reason == "stop"
    )
    before = calls(stack)
    with pytest.raises(openai.PermissionDeniedError) as e:
        c.chat.completions.create(**(params | {"model": "chat-large"}))
    assert e.value.code == "model_not_allowed" and calls(stack) == before


@pytest.mark.parametrize(
    "over,status,code",
    [
        ({"tools": [{"type": "function"}]}, 400, "unsupported_parameter"),
        ({"max_tokens": 1, "max_completion_tokens": 1}, 400, "invalid_request"),
        ({"max_tokens": 5000}, 400, "max_tokens_exceeded"),
        ({"model": "nope"}, 403, "model_not_allowed"),
        ({"model": "synthetic-gemini-standard"}, 403, "model_not_allowed"),
        ({"model": "chat-second", "temperature": 1}, 400, "unsupported_parameter"),
        ({"upstream_url": "https://evil.example"}, 400, "unsupported_parameter"),
    ],
)
def test_t37_t41_rejections_never_reach_upstream(stack, api, over, status, code):
    before = calls(stack)
    r = api.post("chat/completions", json=body() | over)
    assert (r.status_code, r.json()["error"]["code"]) == (status, code)
    assert set(r.json()["error"]) == {"message", "type", "param", "code"}
    assert calls(stack) == before and re.fullmatch(r"req_[0-9a-f]{32}", r.headers["x-request-id"])


def test_paths_headers_and_auth(stack, api):
    for path in ("embeddings", "responses", "audio/transcriptions"):
        assert api.post(path, json={}).status_code == 404
    assert httpx.get(f"{stack.gateway_url}/admin/v1/overview").status_code == 404
    assert api.post("chat/completions", json=body(), headers={"x-goog-api-key": "x"}).status_code == 400
    assert api.post("chat/completions?key=x", json=body()).status_code == 400
    r = httpx.post(f"{stack.gateway_url}/v1/chat/completions", json=body())
    assert r.status_code == 401
    r = api.post("chat/completions", json=body(), headers={"authorization": "Bearer vk_1_2"})
    assert (r.status_code, r.json()["error"]["code"]) == (401, "invalid_api_key")
    r = api.post("chat/completions", content=b"x" * (1024 * 1024 + 1))
    assert r.status_code == 413
    r = api.post("chat/completions", content=b'{"model":"a","model":"b"}')
    assert (r.status_code, r.json()["error"]["code"]) == (400, "invalid_json")
    mine = api.get("models", headers={"x-request-id": "req_" + "0" * 32})
    assert mine.headers["x-request-id"] != "req_" + "0" * 32


def test_defaults_and_messages_forwarded_verbatim(stack, api):
    msgs = [
        {"role": "system", "content": "保持简体與繁體原樣"},
        {"role": "user", "content": " 第一輪\n"},
        {"role": "assistant", "content": "回覆"},
        {"role": "user", "content": "第二輪"},
    ]
    r = api.post("chat/completions", json=body(messages=msgs, max_completion_tokens=9))
    assert r.status_code == 200
    sent = fake_state(stack)["calls"][-1]
    assert sent["body"] == {
        "model": "synthetic-gemini-standard",
        "messages": msgs,
        "max_tokens": 9,
        "stream": False,
    }
    assert not {"x-request-id", "cookie", "idempotency-key"} & set(sent["headers"])
    api.post("chat/completions", json=body())
    assert fake_state(stack)["calls"][-1]["body"]["max_tokens"] == 1024


def test_t39_second_provider_same_adapter(stack, api):
    r = api.post("chat/completions", json=body(model="chat-second"))
    assert "acme" in r.json()["choices"][0]["message"]["content"]
    with api.stream("POST", "chat/completions", json=body(model="chat-second", stream=True)) as s:
        assert "[DONE]" in s.read().decode()
    recent = [c for c in fake_state(stack)["calls"] if c["provider"] == "acme"][-2:]
    assert all("max_completion_tokens" in c["body"] and "max_tokens" not in c["body"] for c in recent)
    assert all(c["authorized"] and "acme" in c["key"] for c in recent)


def test_finish_reasons_and_thinking(stack, api):
    r = api.post("chat/completions", json=body(max_tokens=2)).json()
    assert r["choices"][0]["finish_reason"] == "length"
    r = api.post("chat/completions", json=body("[[filter]]")).json()
    assert r["choices"][0]["finish_reason"] == "content_filter"
    r = api.post("chat/completions", json=body("[[think]]"))
    u = finished(stack, r.headers["x-request-id"])["usage"]
    assert u["billable_output_tokens"] == u["completion_tokens"] + 7
    r = api.post("chat/completions", json=body("[[empty]]"))
    assert r.json()["choices"][0]["message"]["content"] == ""


@pytest.mark.parametrize(
    "cmd,status,code",
    [
        ("429", 502, "upstream_rate_limited"),
        ("500", 502, "upstream_error"),
        ("503", 502, "upstream_error"),
        ("redirect", 502, "upstream_error"),
        ("tool", 502, "upstream_unexpected_finish"),
    ],
)
def test_t42_upstream_errors_one_attempt_and_pending(stack, api, cmd, status, code):
    before = calls(stack)
    r = api.post("chat/completions", json=body(f"[[{cmd}]]"))
    assert (r.status_code, r.json()["error"]["code"]) == (status, code)
    assert "secret upstream detail" not in r.text and "gemini" not in r.text
    assert calls(stack) == before + 1
    row = finished(stack, r.headers["x-request-id"])
    assert row["state"] == "pending_review" and row["settled_microusd"] is None


def test_stream_interrupted_is_not_success(stack, api):
    r = api.post("chat/completions", json=body("[[drop]]", stream=True))
    events = [ln for ln in r.text.split("\n\n") if ln]
    assert r.status_code == 200 and "[DONE]" not in r.text
    assert json.loads(events[-1][6:])["error"]["code"] == "upstream_stream_interrupted"
    assert finished(stack, r.headers["x-request-id"])["state"] == "pending_review"


def test_missing_usage_is_not_invented(stack, api):
    r = api.post("chat/completions", json=body("[[nousage]]"))
    assert r.status_code == 200 and "usage" not in r.json()
    finished(stack, r.headers["x-request-id"])
    s = api.get(f"requests/{r.headers['x-request-id']}").json()
    assert (s["status"], s["usage"], s["reason"]) == ("pending_review", None, "usage_missing")


def test_t18_first_chunk_arrives_before_completion(stack, api):
    t0 = time.monotonic()
    with api.stream("POST", "chat/completions", json=body("[[slow]]", stream=True)) as s:
        it = s.iter_lines()
        next(it)
        first = time.monotonic() - t0
        rest = list(it)
    total = time.monotonic() - t0
    assert rest[-2] == "data: [DONE]" and total - first > 3


@pytest.mark.parametrize("stream", [True, False])
def test_t18_client_disconnect_cancels_and_keeps_reservation(stack, key, stream):
    before = calls(stack)
    with client(stack, key) as c:
        if stream:
            with c.stream("POST", "chat/completions", json=body("[[slow]]", stream=True)) as s:
                rid = s.headers["x-request-id"]
                next(s.iter_lines())
        else:
            with pytest.raises(httpx.ReadTimeout):
                c.post("chat/completions", json=body("[[slow]]"), timeout=3)
            rid = sql(stack, "SELECT request_id FROM requests ORDER BY created_at DESC LIMIT 1")[0][
                "request_id"
            ]
    row = wait_for(lambda: (r := state_of(stack, rid)) and r["state"] == "pending_review" and r, 10)
    assert row["reason"] == "client_disconnected"
    if stream:
        wait_for(lambda: fake_state(stack)["calls"][-1]["disconnected"], 10)
    assert calls(stack) == before + 1
    wait_for(lambda: not children(stack), 10)


def test_idempotency_key(stack, api):
    h = {"idempotency-key": "e2e-1"}
    before = calls(stack)
    assert api.post("chat/completions", json=body(), headers=h).status_code == 200
    r = api.post("chat/completions", json=body(), headers=h)
    assert (r.status_code, r.json()["error"]["code"]) == (409, "idempotency_key_used")
    r = api.post("chat/completions", json=body("別的"), headers=h)
    assert r.json()["error"]["code"] == "idempotency_conflict"
    assert calls(stack) == before + 1


def test_t02_t04_no_plaintext_anywhere(stack, api, key):
    """成功、錯誤、斷線流程之後，掃描日誌、資料庫檔案與稽核匯出。"""
    marker = "合成對話標記-9f3a"
    api.post("chat/completions", json=body(marker))
    api.post("chat/completions", json=body(marker + "[[500]]"))
    wait_for(lambda: (stack.root / "audit-export" / "audit.jsonl").exists())
    needles = [k for p in stack.creds["upstream"].values() for k in p] + [marker, key.split("_")[2]]
    dump = "\n".join(
        str(sql(stack, f'SELECT * FROM "{t["tablename"]}"'))
        for t in sql(stack, "SELECT tablename FROM pg_tables WHERE schemaname='public'")
    )
    files = [p for p in (stack.root / "logs").glob("*.log")] + list((stack.root / "audit-export").iterdir())
    text = dump + "".join(p.read_text(encoding="utf-8", errors="replace") for p in files)
    assert text.count("gemini-v1") > 0
    for n in needles:
        assert n not in text


def test_overrun_suspends_route(stack, admin):
    """上游忽略輸出上限：完整記帳並暫停模型（放最後，會影響其他測試）。"""
    with client(stack, admin.key()) as c:
        r = c.post("chat/completions", json=body("[[overrun]]", model="chat-second"))
        row = finished(stack, r.headers["x-request-id"])
        assert row["settled_microusd"] > row["reserved_microusd"]
        r = c.post("chat/completions", json=body(model="chat-second"))
        assert (r.status_code, r.json()["error"]["code"]) == (503, "service_suspended")
        assert c.post("chat/completions", json=body()).status_code == 200
