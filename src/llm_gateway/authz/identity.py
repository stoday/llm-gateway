"""管理者身分：正式環境使用企業 OIDC（須含 MFA），本機帳號供開發與應變使用。"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import struct
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path

import jwt

from ..common.errors import GatewayError

IDLE = timedelta(minutes=15)
ABSOLUTE = timedelta(hours=10)
STEP_UP = timedelta(minutes=5)


def forbidden(message="權限不足。", code="forbidden") -> GatewayError:
    return GatewayError(403, code, message)


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1)
    return f"{salt.hex()}${dk.hex()}"


def check_password(password: str, stored: str | None) -> bool:
    salt, _, want = (stored or f"{'00' * 16}${'00' * 64}").partition("$")
    dk = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), n=2**14, r=8, p=1)
    return hmac.compare_digest(dk.hex(), want) and stored is not None


def totp(secret_b32: str, step: int) -> str:
    mac = hmac.new(base64.b32decode(secret_b32), struct.pack(">Q", step), hashlib.sha1).digest()
    o = mac[-1] & 15
    return f"{(struct.unpack('>I', mac[o : o + 4])[0] & 0x7FFFFFFF) % 10**6:06d}"


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


@dataclass(frozen=True)
class Session:
    username: str
    roles: frozenset[str]
    projects: frozenset[str]
    csrf: str
    mfa_at: datetime
    local: bool

    @property
    def all_projects(self) -> bool:
        return "*" in self.projects

    def can_see(self, project_id: str | None) -> bool:
        return self.all_projects or (project_id is not None and project_id in self.projects)

    def require(self, *roles: str, project: str | None = None, everything: bool = False) -> None:
        if not self.roles & set(roles):
            raise forbidden()
        if everything and not self.all_projects:
            raise forbidden("此操作需要全域範圍。")
        if project is not None and not self.can_see(project):
            raise forbidden("不在授權專案範圍內。")


class Identity:
    def __init__(self, pool, now):
        self.pool = pool
        self.now = now

    def _verify_totp(self, conn, user: dict, code: str) -> bool:
        """每個時間步只接受一次，避免攔截後重放。"""
        if not user["totp_secret"] or not code.isdigit():
            return False
        current = int(self.now().timestamp()) // 30
        for step in (current - 1, current, current + 1):
            if step > user["totp_last_step"] and hmac.compare_digest(totp(user["totp_secret"], step), code):
                conn.execute("UPDATE users SET totp_last_step=%s WHERE username=%s", (step, user["username"]))
                return True
        return False

    def login_local(self, username: str, password: str, code: str) -> dict:
        if os.environ.get("LOCAL_LOGIN", "disabled") != "enabled":
            raise forbidden("本機登入未啟用，請使用企業 SSO。", "local_login_disabled")
        now = self.now()
        with self.pool.connection() as conn:
            user = conn.execute("SELECT * FROM users WHERE username=%s FOR UPDATE", (username,)).fetchone()
            password_ok = check_password(password, user and user["password_hash"])
            locked = bool(user and user["locked_until"] and user["locked_until"] > now)
            ok = password_ok and not locked and not user["disabled"] and self._verify_totp(conn, user, code)
            if ok:
                conn.execute(
                    "UPDATE users SET failed_logins=0, locked_until=NULL WHERE username=%s", (username,)
                )
                return self._create(conn, username, now)
            if user and not locked:
                n = user["failed_logins"] + 1
                until = now + timedelta(minutes=5) if n >= 5 else None
                conn.execute(
                    "UPDATE users SET failed_logins=%s, locked_until=%s WHERE username=%s",
                    (0 if until else n, until, username),
                )
        raise GatewayError(401, "login_failed", "登入失敗，請確認帳號、密碼與驗證碼。")

    def login_oidc(self, id_token: str, nonce: str) -> dict:
        try:
            issuer, audience = os.environ["OIDC_ISSUER"], os.environ["OIDC_CLIENT_ID"]
            jwks = jwt.PyJWKSet.from_dict(json.loads(Path(os.environ["OIDC_JWKS_FILE"]).read_text()))
            kid = jwt.get_unverified_header(id_token)["kid"]
            claims = jwt.decode(
                id_token,
                jwks[kid].key,
                algorithms=["RS256", "ES256"],
                issuer=issuer,
                audience=audience,
                options={"require": ["exp", "iat", "sub", "nonce"]},
            )
        except (KeyError, OSError, ValueError, jwt.PyJWTError):
            raise GatewayError(401, "login_failed", "SSO 驗證失敗。") from None
        if not hmac.compare_digest(str(claims["nonce"]), nonce):
            raise GatewayError(401, "login_failed", "SSO 驗證失敗。")
        amr = claims.get("amr")
        accepted = set(os.environ.get("OIDC_MFA_AMR", "mfa,otp,hwk,fido").split(","))
        if not isinstance(amr, list) or not accepted & set(map(str, amr)):
            raise GatewayError(401, "mfa_required", "此登入未通過多因素驗證。")
        with self.pool.connection() as conn:
            user = conn.execute(
                "SELECT * FROM users WHERE oidc_subject=%s AND NOT disabled", (claims["sub"],)
            ).fetchone()
            if user is None:
                raise forbidden("此帳號尚未獲派角色。")
            return self._create(conn, user["username"], self.now())

    @staticmethod
    def _create(conn, username, now) -> dict:
        token, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        conn.execute(
            "INSERT INTO sessions (token_hash,username,csrf,created_at,last_seen,mfa_at)"
            " VALUES (%s,%s,%s,%s,%s,%s)",
            (token_hash(token), username, csrf, now, now, now),
        )
        return {"token": token, "csrf": csrf, "username": username}

    def session(self, token: str, touch: bool = True) -> Session:
        """每次呼叫都重讀角色與停用狀態。touch=False 供自動更新使用，不延長閒置時間。"""
        now = self.now()
        with self.pool.connection() as conn:
            row = conn.execute(
                "SELECT s.*, u.roles, u.projects, u.password_hash IS NOT NULL AS local FROM sessions s"
                " JOIN users u USING (username) WHERE token_hash=%s AND NOT s.revoked AND NOT u.disabled",
                (token_hash(token),),
            ).fetchone()
            if row is None or now - row["last_seen"] > IDLE or now - row["created_at"] > ABSOLUTE:
                raise GatewayError(401, "session_expired", "工作階段已失效，請重新登入。")
            if touch:
                conn.execute("UPDATE sessions SET last_seen=%s WHERE token_hash=%s", (now, token_hash(token)))
        return Session(
            row["username"],
            frozenset(row["roles"]),
            frozenset(row["projects"]),
            row["csrf"],
            row["mfa_at"],
            row["local"],
        )

    def logout(self, token: str) -> None:
        with self.pool.connection() as conn:
            conn.execute("UPDATE sessions SET revoked=true WHERE token_hash=%s", (token_hash(token),))

    def step_up(self, conn, s: Session, code: str) -> None:
        """上游撤銷前再次驗證。本機帳號須提供新的 TOTP，SSO 帳號須於五分鐘內重新登入。"""
        if s.local:
            user = conn.execute("SELECT * FROM users WHERE username=%s FOR UPDATE", (s.username,)).fetchone()
            ok = self._verify_totp(conn, user, code)
        else:
            ok = self.now() - s.mfa_at <= STEP_UP
        if not ok:
            raise forbidden("請再次驗證身分；同一組驗證碼不可重複使用。", "reauth_required")
