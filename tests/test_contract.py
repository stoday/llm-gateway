"""純邏輯契約：請求解析、共用轉接器、程序訊息與信封加密。"""

import json

import pytest
from cryptography.exceptions import InvalidTag

from llm_gateway.common import chat, strict_json
from llm_gateway.common.errors import GatewayError
from llm_gateway.common.money import token_cost, usd
from llm_gateway.proxy import adapter, channel, envelope

OK = {"model": "m", "messages": [{"role": "user", "content": "你好"}]}


def parse(**over):
    return chat.parse(json.dumps(OK | over).encode(), 1 << 20)


def test_accepts_supported_fields():
    msgs = [
        {"role": "system", "content": "s"},
        {"role": "user", "content": "a"},
        {"role": "assistant", "content": "b"},
        {"role": "user", "content": "c"},
    ]
    r = parse(
        messages=msgs, max_tokens=5, stream=True, stream_options={"include_usage": True}, temperature=0, n=1
    )
    assert (r.max_output, r.stream, r.include_usage, r.temperature) == (5, True, True, 0.0)
    assert r.message_dicts() == msgs


@pytest.mark.parametrize(
    "over,param",
    [
        ({"tools": []}, "tools"),
        ({"base_url": "https://evil"}, "base_url"),
        ({"max_tokens": 1, "max_completion_tokens": 1}, "max_tokens"),
        ({"max_tokens": 0}, "max_tokens"),
        ({"max_tokens": True}, "max_tokens"),
        ({"max_tokens": 1.0}, "max_tokens"),
        ({"n": 2}, "n"),
        ({"n": True}, "n"),
        ({"stream": 1}, "stream"),
        ({"stream_options": {"include_usage": True}}, "stream_options"),
        ({"stream": True, "stream_options": {"x": 1}}, "stream_options"),
        ({"temperature": 2.1}, "temperature"),
        ({"temperature": True}, "temperature"),
        ({"messages": []}, "messages"),
        ({"messages": [{"role": "assistant", "content": "x"}]}, "messages"),
        ({"messages": [{"role": "user", "content": [{"type": "text"}]}]}, "messages[0].content"),
        ({"messages": [{"role": "user", "content": "x", "name": "y"}]}, "messages[0]"),
        (
            {"messages": [{"role": "user", "content": "x"}, {"role": "system", "content": "y"}]},
            "messages[1].role",
        ),
        ({"messages": [{"role": "tool", "content": "x"}]}, "messages[0].role"),
        ({"messages": [{"role": "user", "content": "\ud800"}]}, "messages[0].content"),
        ({"model": None}, "model"),
    ],
)
def test_rejects(over, param):
    with pytest.raises(GatewayError) as e:
        parse(**over)
    assert (e.value.status, e.value.param) == (400, param)


@pytest.mark.parametrize(
    "raw", [b'{"model":"a","model":"b"}', b"[]", b"{", b"\xff", b'{"temperature":NaN}', b"[" * 100_000]
)
def test_rejects_malformed_json(raw):
    with pytest.raises(GatewayError) as e:
        chat.parse(raw, 1 << 20)
    assert e.value.status == 400


def test_size_limit_and_no_echo():
    with pytest.raises(GatewayError) as e:
        chat.parse(b"x" * 11, 10)
    assert e.value.status == 413
    with pytest.raises(GatewayError) as e:
        parse(messages=[{"role": "user", "content": 5, "secret-text": 1}])
    assert "secret-text" not in json.dumps(e.value.body())


def test_token_bound_covers_bytes():
    r = parse(messages=[{"role": "user", "content": "漢" * 100}])
    assert r.input_token_upper_bound >= 300


def test_money_rounds_up():
    assert token_cost(1, 1) == 1
    assert token_cost(1_000_000, 300_000) == 300_000
    assert token_cost(0, 5) == 0
    assert (usd(1_500_000), usd(16), usd(None), usd(-20000)) == (
        "US$1.50",
        "US$0.000016",
        "無資料",
        "-US$0.02",
    )


CAP = {"output_limit_field": "max_tokens", "stream": True, "stream_usage": True, "system_role": True}


def test_adapter_only_sends_verified_fields():
    msgs = [{"role": "user", "content": "x"}]
    b = adapter.build_request(CAP, "real", msgs, 7, True, None)
    assert b == {
        "model": "real",
        "messages": msgs,
        "max_tokens": 7,
        "stream": True,
        "stream_options": {"include_usage": True},
    }
    second = CAP | {"output_limit_field": "max_completion_tokens", "stream_usage": False}
    b2 = adapter.build_request(second, "real", msgs, 7, True, None)
    assert "max_tokens" not in b2 and b2["max_completion_tokens"] == 7 and "stream_options" not in b2
    for cap, kw in [(CAP, {"temperature": 1.0}), (CAP | {"stream": False}, {"temperature": None})]:
        with pytest.raises(adapter.UnsupportedFeature):
            adapter.build_request(cap, "real", msgs, 7, True, **kw)
    with pytest.raises(adapter.UnsupportedFeature):
        adapter.build_request(
            CAP | {"system_role": False}, "r", [{"role": "system", "content": "s"}], 1, False, None
        )
    with pytest.raises(adapter.AdapterError):
        adapter.build_request({}, "real", msgs, 7, False, None)


def test_usage_normalization():
    n = adapter.normalize_usage
    assert n({"prompt_tokens": 4, "completion_tokens": 2, "total_tokens": 6})["billable_output_tokens"] == 2
    # 思考 Token 只出現在 total
    assert n({"prompt_tokens": 4, "completion_tokens": 2, "total_tokens": 16})["billable_output_tokens"] == 12
    for bad in (
        None,
        {},
        {"prompt_tokens": 4, "completion_tokens": 2},
        {"prompt_tokens": -1, "completion_tokens": 2, "total_tokens": 1},
        {"prompt_tokens": 4, "completion_tokens": 2, "total_tokens": 5},
        {
            "prompt_tokens": 1,
            "completion_tokens": 1,
            "total_tokens": 2,
            "prompt_tokens_details": {"cached_tokens": 9},
        },
        {"prompt_tokens": True, "completion_tokens": 2, "total_tokens": 5},
    ):
        assert n(bad) is None


def test_parse_events():
    p = adapter.parse_event
    assert p('{"choices":[{"delta":{"content":"a"},"finish_reason":null}]}') == ("a", None, None)
    assert p('{"choices":[],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}')[2]
    for bad in (
        '{"choices":[{"delta":{},"finish_reason":"tool_calls"}]}',
        '{"error":{}}',
        "nope",
        '{"choices":[{},{}]}',
        '{"choices":[{"delta":{"content":5}}]}',
    ):
        with pytest.raises(adapter.AdapterError):
            p(bad)
    with pytest.raises(adapter.AdapterError):
        adapter.parse_response(b'{"choices":[]}')


def test_fingerprint_binds_everything():
    b = {"model": "m", "max_tokens": 5}
    f = adapter.fingerprint("e1", b)
    assert f == adapter.fingerprint("e1", {"max_tokens": 5, "model": "m"})
    assert len({f, adapter.fingerprint("e2", b), adapter.fingerprint("e1", b | {"max_tokens": 6})}) == 3


def test_channel_rejects_tampering():
    raw = channel.encode("delta", "r1", 0, text="x")
    assert channel.decode(raw, "r1", 0)["text"] == "x"
    extra = strict_json.canonical({"t": "delta", "rid": "r1", "seq": 0, "text": "x", "key": "leak"})
    for r, rid, seq in [
        (raw, "r2", 0),
        (raw, "r1", 1),
        (extra, "r1", 0),
        (b"[]", "r1", 0),
        (b'{"t":[]}', "r1", 0),
    ]:
        with pytest.raises(channel.ChannelError):
            channel.decode(r, rid, seq)


def test_envelope_binds_context():
    ctx = envelope.aad("prod", "gemini", "e", 1)
    dek, nonce, ct, tag = envelope.seal(b"SECRET", ctx)
    out = bytearray(4096)
    n = envelope.open_into(dek, nonce, ct, tag, ctx, out)
    assert bytes(out[:n]) == b"SECRET" and b"SECRET" not in ct
    for other in (envelope.aad("test", "gemini", "e", 1), envelope.aad("prod", "gemini", "e", 2)):
        with pytest.raises(InvalidTag):
            envelope.open_into(dek, nonce, ct, tag, other, bytearray(4096))
    assert envelope.seal(b"SECRET", ctx)[0] != dek
