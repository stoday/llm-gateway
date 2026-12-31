from __future__ import annotations

import asyncio
import os

import uvicorn

from ..common.db import pool, read_secret
from ..common.server import TLSFiles, config
from ..policy import PolicyStore
from .app import admin_app, background, build, data_app


async def main() -> None:
    svc, ctl = build(pool(read_secret("DATABASE_DSN"), 20), PolicyStore.from_env())
    host = os.environ.get("BIND_HOST", "127.0.0.1")
    data = uvicorn.Server(
        config(
            data_app(svc), host=host, port=int(os.environ["DATA_PORT"]), mtls=TLSFiles.from_env("DATA_TLS")
        )
    )
    admin = uvicorn.Server(
        config(
            admin_app(ctl), host=host, port=int(os.environ["ADMIN_PORT"]), mtls=TLSFiles.from_env("ADMIN_TLS")
        )
    )
    async with background(svc, os.environ.get("AUDIT_EXPORT_DIR")):
        tasks = [asyncio.create_task(data.serve()), asyncio.create_task(admin.serve())]
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        # 任一監聽端停止即整體結束，由容器監督機制重啟
        data.should_exit = admin.should_exit = True
        await asyncio.gather(*tasks)


if __name__ == "__main__":
    asyncio.run(main())
