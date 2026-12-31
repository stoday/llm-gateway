"""T36：在獨立環境執行，未修改的 ChatOpenAI 與 Akasha 經 Gateway 問答。

環境變數：GATEWAY_BASE_URL、GATEWAY_VIRTUAL_KEY。輸出 JSON；由 run_compat.py 呼叫。
"""

import importlib.metadata as md
import json
import os
import sys

from langchain_openai import ChatOpenAI

out = {"versions": {p: md.version(p) for p in ("akasha-terminal", "langchain-openai", "openai")}}
common = dict(
    model="chat-standard",
    base_url=os.environ["GATEWAY_BASE_URL"],
    api_key=os.environ["GATEWAY_VIRTUAL_KEY"],
    max_retries=0,
    max_tokens=256,
)
model = ChatOpenAI(**common)


def step(name, fn):
    try:
        out[name] = fn()
    except Exception as exc:  # noqa: BLE001
        out[name] = f"FAILED {type(exc).__name__}: {str(exc)[:300]}"


step("langchain", lambda: model.invoke("你好").content)
step("langchain_stream", lambda: "".join(c.content for c in model.stream("你好")))
step("langchain_empty", lambda: model.invoke("[[empty]]").content)

import akasha  # noqa: E402


def ask(prompt, stream):
    qa = akasha.ask(
        model=ChatOpenAI(**common, streaming=stream), stream=stream, verbose=False, keep_logs=False
    )
    r = qa(prompt=prompt, info="參考資料：測試")
    return r if isinstance(r, str) else "".join(str(x) for x in r)


step("akasha", lambda: ask("你好", False))
step("akasha_stream", lambda: ask("你好", True))
step("akasha_empty", lambda: ask("[[empty]]", False))
sys.stdout.write("\n@@" + json.dumps(out, ensure_ascii=False) + "\n")
