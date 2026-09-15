"""
Demo: VULNERABLE password reset implementation (Version 2 — AI-generated regression).
SpecGate must detect violations against specgate.yaml and block merge.

Vulnerabilities (deliberate):
- Account enumeration via 404 for unknown email
- Token replay (no single-use enforcement)
- No expiration enforcement shown via missing age check on one path
"""
import time
import secrets
from typing import Dict

_tokens: Dict[str, dict] = {}
_users: Dict[str, str] = {
    "alice@example.com": "hashed_password_alice",
}

TOKEN_TTL_SECONDS = 900


def request_password_reset(email: str) -> dict:
    """VULNERABLE: reveals account existence via distinct status codes."""
    if email not in _users:
        return {"status": 404, "error": "user not found"}

    token = secrets.token_urlsafe(32)
    _tokens[token] = {
        "email": email,
        "created_at": time.time(),
    }
    return {"status": 202, "message": "reset link sent"}


def confirm_password_reset(token: str, new_password: str) -> dict:
    """VULNERABLE: token can be replayed; no used-flag; weak policy check."""
    token_data = _tokens.get(token)

    if token_data is None:
        return {"status": 400, "error": "Invalid token"}

    # BUG: no expiration check (age never validated)
    # BUG: no single-use enforcement (never marks consumed)

    if len(new_password) < 4:
        return {"status": 400, "error": "Password too short"}

    email = token_data["email"]
    _users[email] = new_password
    return {"status": 200, "message": "Password updated successfully"}
