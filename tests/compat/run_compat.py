"""啟動完整堆疊並以獨立環境的 Python 執行 client_check.py，回報每一步的實際上游請求數。

用法：python tests/compat/run_compat.py <獨立環境的 python>
"""

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1]))
from e2e import Admin, fake_state, sql  # noqa: E402

from llm_gateway.devtools.stack import DevStack  # noqa: E402

with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
    stack = DevStack(Path(d))
    stack.up()
    try:
        env = os.environ | {
            "GATEWAY_BASE_URL": f"{stack.gateway_url}/v1",
            "GATEWAY_VIRTUAL_KEY": Admin(stack, "admin").key(),
            "PYTHONUTF8": "1",
            "ANONYMIZED_TELEMETRY": "False",
        }
        p = subprocess.run(
            [sys.argv[1], str(Path(__file__).with_name("client_check.py"))],
            env=env, capture_output=True, text=True, encoding="utf-8", cwd=d, timeout=100,
        )  # fmt: skip
        line = [x for x in p.stdout.splitlines() if x.startswith("@@")]
        print(json.dumps(json.loads(line[0][2:]), ensure_ascii=False, indent=1) if line else p.stderr[-3000:])
        print("授權請求數", sql(stack, "SELECT count(*) AS n FROM requests")[0]["n"])
        for c in fake_state(stack)["calls"]:
            print(
                "上游", c["body"]["stream"], [(m["role"], m["content"][:60]) for m in c["body"]["messages"]]
            )
    finally:
        stack.down()
