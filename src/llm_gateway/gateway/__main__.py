from __future__ import annotations

import asyncio
import os

import httpx
import uvicorn

from ..common.server import config
from .app import create_app


def main() -> None:
    env = os.environ.get
    timeout = httpx.Timeout(200, connect=2)
    limits = httpx.Limits(max_connections=200, max_keepalive_connections=0)
    if sock := env("PROXY_SOCKET"):
        transport = httpx.AsyncHTTPTransport(uds=sock, limits=limits)
        client = httpx.AsyncClient(
            transport=transport, base_url="http://credential-proxy", timeout=timeout, trust_env=False
        )
    elif env("GATEWAY_ENV", "production") != "production":
        client = httpx.AsyncClient(
            base_url=os.environ["PROXY_URL"], timeout=timeout, limits=limits, trust_env=False
        )
    else:
        raise SystemExit("正式環境必須使用 Unix socket。")
    tls = (env("TLS_CERT"), env("TLS_KEY")) if env("TLS_CERT") else None
    app = create_app(client, per_minute=int(env("ENTRY_REQUESTS_PER_MINUTE", "600")))
    conf = config(app, host=env("BIND_HOST", "127.0.0.1"), port=int(env("PORT", "8000")), tls=tls)
    asyncio.run(uvicorn.Server(conf).serve())


if __name__ == "__main__":
    main()
