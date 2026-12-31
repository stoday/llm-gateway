"""信封式加密：每版本一把隨機 AES-256 資料金鑰，AAD 綁定環境、供應商、端點與版本。"""

from __future__ import annotations

import base64
import os

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

NONCE = 12
TAG = 16


def aad(environment: str, provider: str, endpoint_id: str, version: int) -> bytes:
    return f"llm-gateway/v1|{environment}|{provider}|{endpoint_id}|{version}".encode()


def seal(plaintext: bytes | bytearray, context: bytes) -> tuple[bytearray, bytes, bytes, bytes]:
    """回傳 (dek, nonce, ciphertext, tag)。每次都使用新的 DEK，因此 nonce 不會重複。"""
    dek, nonce = bytearray(os.urandom(32)), os.urandom(NONCE)
    enc = Cipher(algorithms.AES(dek), modes.GCM(nonce)).encryptor()
    enc.authenticate_additional_data(context)
    ciphertext = enc.update(plaintext) + enc.finalize()
    return dek, nonce, ciphertext, enc.tag


def open_into(dek, nonce: bytes, ciphertext: bytes, tag: bytes, context: bytes, out) -> int:
    """直接解密到呼叫端的鎖定緩衝區；標籤驗證失敗時拋出 InvalidTag，呼叫端須覆寫緩衝區。"""
    dec = Cipher(algorithms.AES(dek), modes.GCM(nonce, tag)).decryptor()
    dec.authenticate_additional_data(context)
    n = dec.update_into(ciphertext, out)
    dec.finalize()
    return n


def kms_body(field: str, value: bytes | bytearray, context: bytes) -> dict:
    return {
        field: base64.b64encode(value).decode(),
        "additionalAuthenticatedData": base64.b64encode(context).decode(),
    }
