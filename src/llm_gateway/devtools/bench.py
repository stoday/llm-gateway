"""T12 延遲量測：模擬上游、固定並行、1 KiB 輸入。回報額外首位元組延遲。

uv run python -m llm_gateway.devtools.bench --seconds 45
"""

from __future__ import annotations

import argparse
import asyncio
import json
import statistics
import sys
import tempfile
import threading
import time
from collections import Counter
from pathlib import Path

import httpx
import psutil

from .stack import DevStack, default_catalog, default_policy


def pct(values, p):
    s = sorted(values)
    return round(s[min(len(s) - 1, int(len(s) * p))] * 1000) if s else None


async def load(url, headers, payload, concurrency, seconds, ctx=True):
    times, outcomes = [], Counter()
    end = time.monotonic() + seconds

    async def one(c):
        while time.monotonic() < end:
            t0 = time.perf_counter()
            first = None
            tail = b""
            try:
                async with c.stream("POST", url, json=payload, headers=headers) as r:
                    async for part in r.aiter_raw():
                        first = first or time.perf_counter() - t0
                        tail = (tail + part)[-200:]
                    good = r.status_code == 200 and b"[DONE]" in tail
                    outcomes["ok" if good else r.status_code] += 1
                    if good:
                        times.append(first)
            except httpx.HTTPError as exc:
                outcomes[type(exc).__name__] += 1

    async with httpx.AsyncClient(
        verify=ctx, timeout=60, trust_env=False, limits=httpx.Limits(max_connections=None)
    ) as c:
        await asyncio.gather(*(one(c) for _ in range(concurrency)))
    return times, outcomes


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--seconds", type=float, default=45)
    p.add_argument("--concurrency", type=int, default=20)
    p.add_argument("--upstream-latency", type=float, default=0.02, help="模擬上游回應前的秒數")
    p.add_argument("--dsn", help="既有測試 PostgreSQL 的資料庫連線字串")
    a = p.parse_args()
    policy, catalog = default_policy(), default_catalog()
    for scope in ("global_limits", "provider_limits", "project_limits", "credential_limits"):
        policy[scope] = {k: 10**12 if "microusd" in k else 10**9 for k in policy[scope]} | {"concurrency": 64}
    policy["anomaly"]["five_minute_suspend_pct"] = 100
    for s in catalog["project_settings"]:
        s |= {
            "hourly_microusd": None,
            "daily_microusd": None,
            "monthly_microusd": None,
            "requests_per_minute": None,
            "concurrency": None,
        }
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
        env = {
            "MAX_WORKERS": str(a.concurrency),
            "MAX_WAITING": str(a.concurrency),
            "FAKES_LATENCY": str(a.upstream_latency),
            "ENTRY_REQUESTS_PER_MINUTE": "1000000",
        }
        stack = DevStack(Path(d), env=env, uds=sys.platform == "linux", owner_dsn=a.dsn)
        stack.policy = policy
        stack.up(catalog)
        try:
            run(stack, a)
        finally:
            stack.down()


def run(stack: DevStack, a) -> None:
    import ssl

    from ..common.server import TLSFiles, client_context

    pki = stack.root / "pki"
    ctx = client_context(TLSFiles(str(pki / "cli.crt"), str(pki / "cli.key"), str(pki / "admin-ca.crt")))
    user = stack.creds["users"]["admin"]
    with httpx.Client(base_url=f"https://localhost:{stack.ports['admin']}", verify=ctx) as c:
        s = c.post(
            "/admin/v1/session",
            json={"username": "admin", "password": user["password"], "totp": stack.totp("admin")},
        ).json()
        key = c.post(
            "/admin/v1/keys",
            json={"project_id": "research", "owner": "bench", "days": 1},
            headers={"authorization": f"Bearer {s['token']}", "x-csrf-token": s["csrf"]},
        ).json()["virtual_key"]
    text = "a" * 1024
    body = {"model": "chat-standard", "messages": [{"role": "user", "content": text}], "stream": True}

    with stack.fakes() as f:
        kms0 = f.get("/_test/state").json()["counts"].get("kms", 0)

    peak, stop = 0, threading.Event()

    def sample():
        nonlocal peak
        root = psutil.Process(stack.procs["proxy"].pid)
        while not stop.wait(0.25):
            total = 0
            for proc in (root, *root.children(recursive=True)):
                try:
                    total += proc.memory_info().rss
                except psutil.Error:
                    pass
            peak = max(peak, total)

    t = threading.Thread(target=sample)
    t.start()
    url, auth = f"{stack.gateway_url}/v1/chat/completions", {"authorization": f"Bearer {key}"}
    asyncio.run(load(url, auth, body, 2, 2))  # 暖機
    single, _ = asyncio.run(load(url, auth, body, 1, 5))
    times, outcomes = asyncio.run(load(url, auth, body, a.concurrency, a.seconds))
    stop.set()
    t.join()
    cpu = {}
    for name, proc in stack.procs.items():
        try:
            q = psutil.Process(proc.pid).cpu_times()
            cpu[name] = round(
                q.user + q.system + getattr(q, "children_user", 0) + getattr(q, "children_system", 0), 1
            )
        except psutil.Error:
            pass
    with stack.fakes() as f:
        kms = f.get("/_test/state").json()["counts"]["kms"] - kms0
    # 基準：同樣並行直接打模擬上游；放在最後，避免 D 把直連流量判為盜用而隔離
    upstream = next(iter(stack.creds["upstream"]["gemini"]))
    direct = body | {"model": "synthetic-gemini-standard", "max_tokens": 1024}
    fakes = ssl.create_default_context(cafile=str(pki / "fakes-ca.crt"))
    base, _ = asyncio.run(
        load(
            f"{stack.fakes_url}/gemini/v1beta/openai/chat/completions",
            {"authorization": f"Bearer {upstream}"},
            direct,
            a.concurrency,
            4,
            fakes,
        )
    )
    baseline = statistics.median(base)
    extra = [x - baseline for x in times]
    n = sum(outcomes.values())
    print(
        json.dumps(
            {
                "平台": sys.platform,
                "並行": a.concurrency,
                "秒數": a.seconds,
                "模擬上游延遲秒": a.upstream_latency,
                "請求數": n,
                "每秒完成": round(len(times) / a.seconds, 1),
                "結果": {str(k): v for k, v in outcomes.items()},
                "上游基準首位元組中位數_ms": round(baseline * 1000),
                "額外首位元組_ms": {"p50": pct(extra, 0.5), "p95": pct(extra, 0.95), "p99": pct(extra, 0.99)},
                "單一並行額外首位元組_ms": {
                    "p50": pct([x - baseline for x in single], 0.5),
                    "p95": pct([x - baseline for x in single], 0.95),
                },
                "代理與子程序峰值RSS加總_MiB": round(peak / 1048576),
                "KMS解密總次數": kms,
                "各程序累計CPU秒_含啟動": cpu,
            },
            ensure_ascii=False,
            indent=1,
        ),
        flush=True,
    )


if __name__ == "__main__":
    main()
