"""uvicorn 協定擴充：由核心 (SO_PEERCRED) 與 TLS 憑證取得呼叫者身分，而非由標頭自報。"""

from __future__ import annotations

import socket
import ssl
import struct

import uvicorn
from uvicorn.protocols.http.h11_impl import H11Protocol

from .tls import TLSFiles, client_context

__all__ = ["IdentityProtocol", "TLSFiles", "client_context", "config"]


class IdentityProtocol(H11Protocol):
    """把 peer_uid 與 peer_cn 寫入 request.state；allowed_uids 不符則直接關閉連線。"""

    allowed_uids: frozenset[int] | None = None

    def connection_made(self, transport):  # type: ignore[override]
        uid = cn = None
        sock = transport.get_extra_info("socket")
        if sock is not None and sock.family == getattr(socket, "AF_UNIX", None):
            raw = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
            _, uid, _ = struct.unpack("3i", raw)
            if self.allowed_uids is not None and uid not in self.allowed_uids:
                transport.abort()
                return
        tls = transport.get_extra_info("ssl_object")
        if tls is not None:
            for rdn in (tls.getpeercert() or {}).get("subject", ()):
                for key, value in rdn:
                    if key == "commonName":
                        cn = value
        self.app_state = {**self.app_state, "peer_uid": uid, "peer_cn": cn}
        super().connection_made(transport)

    def data_received(self, data):
        if self.transport is not None:
            super().data_received(data)

    def connection_lost(self, exc):
        if self.transport is not None:
            super().connection_lost(exc)

    def eof_received(self):
        return None


def protocol_for(allowed_uids: frozenset[int] | None):
    return type("BoundIdentityProtocol", (IdentityProtocol,), {"allowed_uids": allowed_uids})


def config(
    app, *, host="127.0.0.1", port=0, uds=None, mtls: TLSFiles | None = None, uids=None, tls=None
) -> uvicorn.Config:
    kw = {}
    if mtls:
        kw = dict(
            ssl_certfile=mtls.cert,
            ssl_keyfile=mtls.key,
            ssl_ca_certs=mtls.ca,
            ssl_cert_reqs=ssl.CERT_REQUIRED,
        )
    elif tls:
        kw = dict(ssl_certfile=tls[0], ssl_keyfile=tls[1])
    return uvicorn.Config(
        app,
        host=host,
        port=port,
        uds=uds,
        http=protocol_for(uids),
        ws="none",
        access_log=False,
        log_level="warning",
        server_header=False,
        proxy_headers=False,
        timeout_graceful_shutdown=5,
        **kw,
    )
