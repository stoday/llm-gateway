"""離線政策發布工具。簽署私鑰不得進入 VM 1 或 VM 2。"""

from __future__ import annotations

import argparse
import base64
import getpass
import os
import sys
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    BestAvailableEncryption,
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
    load_pem_private_key,
    load_pem_public_key,
)

from .policy import PolicyError, SecurityPolicy, parse_policy


def keygen(private: Path, public: Path, password: bytes | None) -> None:
    if private.exists():
        raise SystemExit("拒絕覆寫既有的簽署私鑰。")
    key = Ed25519PrivateKey.generate()
    enc = BestAvailableEncryption(password) if password else NoEncryption()
    fd = os.open(private, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, enc))
    public.write_bytes(key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo))


def sign(policy: Path, private: Path, password: bytes | None) -> SecurityPolicy:
    raw = policy.read_bytes()
    parsed = parse_policy(raw)
    key = load_pem_private_key(private.read_bytes(), password)
    policy.with_name(policy.name + ".sig").write_bytes(base64.b64encode(key.sign(raw)) + b"\n")
    return parsed


def _flat(d, prefix=""):
    out = {}
    items = d.items() if isinstance(d, dict) else enumerate(d)
    for k, v in items:
        name = f"{prefix}{k}"
        if isinstance(v, (dict, list)):
            out |= _flat(v, name + ".")
        else:
            out[name] = v
    return out


def diff(old: SecurityPolicy, new: SecurityPolicy) -> list[str]:
    a, b = _flat(old.model_dump(mode="json")), _flat(new.model_dump(mode="json"))
    return [f"{k}: {a.get(k, '∅')} → {b.get(k, '∅')}" for k in sorted(a | b) if a.get(k) != b.get(k)]


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("keygen")
    s.add_argument("--private", type=Path, required=True)
    s.add_argument("--public", type=Path, required=True)
    s = sub.add_parser("sign")
    s.add_argument("policy", type=Path)
    s.add_argument("--private", type=Path, required=True)
    s = sub.add_parser("verify")
    s.add_argument("policy", type=Path)
    s.add_argument("--public", type=Path, required=True)
    s = sub.add_parser("diff")
    s.add_argument("old", type=Path)
    s.add_argument("new", type=Path)
    a = p.parse_args()
    try:
        if a.cmd == "keygen":
            pw = getpass.getpass("簽署私鑰密碼：").encode()
            if not pw:
                raise SystemExit("必須設定密碼。")
            keygen(a.private, a.public, pw)
        elif a.cmd == "sign":
            print("已簽署版本", sign(a.policy, a.private, getpass.getpass("簽署私鑰密碼：").encode()).version)
        elif a.cmd == "verify":
            raw = a.policy.read_bytes()
            sig = base64.b64decode(a.policy.with_name(a.policy.name + ".sig").read_bytes())
            load_pem_public_key(a.public.read_bytes()).verify(sig, raw)
            print("簽章有效，版本", parse_policy(raw).version)
        else:
            old, new = parse_policy(a.old.read_bytes()), parse_policy(a.new.read_bytes())
            if new.version <= old.version:
                print("警告：新版本號必須大於舊版本。", file=sys.stderr)
            print("\n".join(diff(old, new)) or "無差異")
    except InvalidSignature:
        raise SystemExit("簽章無效。") from None
    except PolicyError as exc:
        raise SystemExit(f"政策驗證失敗：{exc.code}") from None
