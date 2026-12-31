"""用戶端 mTLS。只依賴標準函式庫，讓一次性子程序不必載入伺服器框架。"""

from __future__ import annotations

import os
import ssl
from dataclasses import dataclass


@dataclass(frozen=True)
class TLSFiles:
    cert: str
    key: str
    ca: str

    @classmethod
    def from_env(cls, prefix: str = "MTLS") -> TLSFiles:
        return cls(*(os.environ[f"{prefix}_{n}"] for n in ("CERT", "KEY", "CA")))


def client_context(files: TLSFiles) -> ssl.SSLContext:
    """只信任指定的私有 CA，並出示自己的工作負載憑證。"""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_verify_locations(files.ca)
    ctx.load_cert_chain(files.cert, files.key)
    return ctx
