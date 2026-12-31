from __future__ import annotations

import asyncio
import contextlib
import os
import socket
import stat


def bind_socket(path: str) -> socket.socket:
    """自行綁定並固定為 0660，僅 A、B 共用群組可連；交由 uvicorn 綁定會被改成 0666。"""
    with contextlib.suppress(FileNotFoundError):
        if stat.S_ISSOCK(os.lstat(path).st_mode):
            os.unlink(path)
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    old = os.umask(0o117)
    try:
        sock.bind(path)
    finally:
        os.umask(old)
    return sock


def main() -> None:
    # spawn 子程序會重新匯入本模組；伺服器相依只在主程序載入，子程序才能保持精簡
    import uvicorn

    from ..common.server import TLSFiles, client_context, config
    from .app import ProxyConfig, create_app, load_endpoints
    from .manager import Control, Settings

    production = os.environ.get("GATEWAY_ENV", "production") == "production"
    tls = TLSFiles.from_env("CONTROL_TLS")
    endpoints, kms = load_endpoints(os.environ["ENDPOINTS_PATH"], production)
    url = os.environ["CONTROL_URL"]
    cfg = ProxyConfig(endpoints, kms, url, vars(tls).copy(), production)
    env = os.environ.get
    settings = Settings(
        max_workers=int(env("MAX_WORKERS", "8")),
        max_waiting=int(env("MAX_WAITING", "16")),
        queue_seconds=float(env("QUEUE_SECONDS", "2")),
        idle_seconds=float(env("IDLE_SECONDS", "30")),
        stream_check_seconds=min(5.0, float(env("STREAM_CHECK_SECONDS", "5"))),
        secure_memory_required=production or env("SECURE_MEMORY", "required") == "required",
    )
    app = create_app(cfg, settings, Control(url, client_context(tls)))
    uds = env("PROXY_SOCKET")
    if uds:
        uids = frozenset(int(x) for x in os.environ["ALLOWED_PEER_UIDS"].split(","))
        conf, sockets = config(app, uds=uds, uids=uids), [bind_socket(uds)]
    elif production:
        raise SystemExit("正式環境必須使用 Unix socket。")
    else:
        conf, sockets = config(app, port=int(os.environ["PROXY_PORT"])), None
    asyncio.run(uvicorn.Server(conf).serve(sockets=sockets))


if __name__ == "__main__":
    main()
