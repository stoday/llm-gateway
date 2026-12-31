from __future__ import annotations

import asyncio
import os

import httpx
import uvicorn

from ..common.db import read_secret
from ..common.server import TLSFiles, client_context, config
from .app import OidcConfig, create_app


def main() -> None:
    env = os.environ.get
    production = env("GATEWAY_ENV", "production") == "production"
    control = httpx.AsyncClient(
        base_url=os.environ["CONTROL_URL"],
        verify=client_context(TLSFiles.from_env("CONTROL_TLS")),
        timeout=10,
        trust_env=False,
    )
    oidc = None
    if env("OIDC_AUTHORIZE_URL"):
        oidc = OidcConfig(
            os.environ["OIDC_AUTHORIZE_URL"],
            os.environ["OIDC_TOKEN_URL"],
            os.environ["OIDC_CLIENT_ID"],
            read_secret("OIDC_CLIENT_SECRET"),
            os.environ["OIDC_REDIRECT_URL"],
            env("OIDC_CA_FILE"),
        )
    tls = (env("TLS_CERT"), env("TLS_KEY")) if env("TLS_CERT") else None
    if production and not tls:
        raise SystemExit("正式環境的管理介面必須使用 HTTPS。")
    app = create_app(control, env("GATEWAY_PUBLIC_URL", ""), env("LOCAL_LOGIN") == "enabled", oidc)
    conf = config(app, host=env("BIND_HOST", "127.0.0.1"), port=int(env("PORT", "8080")), tls=tls)
    asyncio.run(uvicorn.Server(conf).serve())


if __name__ == "__main__":
    main()
