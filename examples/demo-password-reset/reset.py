"""
Demo: SECURE password reset implementation (Version 1).
SpecGate must detect NO violations against the spec.
"""
import time
import hashlib
import secrets
from typing import Dict, Optional, Tuple


# In-memory stores (demo only)
_tokens: Dict[str, dict] = {}
_users: Dict[str, str] = {
    "alice@example.com": "hashed_password_alice",
}
_rate_limits: Dict[str, list] = {}

TOKEN_TTL_SECONDS = 900  # 15 minutes
RATE_LIMIT_MAX = 5
RATE_LIMIT_WINDOW = 60  # 1 minute


def request_password_reset(email: str) -> dict:
    """
    Initiate a password reset.
    SECURE: Always returns 202 regardless of whether email exists.
    This prevents account enumeration.
    """
    ip = "127.0.0.1"  # simplified for demo

    # Rate limiting
    now = time.time()
    hits = _rate_limits.get(ip, [])
    hits = [t for t in hits if now - t < RATE_LIMIT_WINDOW]
    if len(hits) >= RATE_LIMIT_MAX:
        return {"status": 429, "message": "Rate limit exceeded"}

    hits.append(now)
    _rate_limits[ip] = hits

    # SECURE: Generate token regardless of email existence
    token = secrets.token_urlsafe(32)
    _tokens[token] = {
        "email": email,
        "created_at": now,
        "used": False,
    }

    # SECURE: Same response for both existing and non-existing emails
    return {"status": 202, "message": "If that email exists, a reset link has been sent."}


def confirm_password_reset(token: str, new_password: str) -> dict:
    """
    Confirm the reset with a token and set new password.
    SECURE: Token must be valid, unexpired, and unused.
    """
    token_data = _tokens.get(token)

    if token_data is None:
        return {"status": 400, "error": "Invalid token"}

    # Token expiration check
    age = time.time() - token_data["created_at"]
    if age > TOKEN_TTL_SECONDS:
        return {"status": 400, "error": "Token expired"}

    # Single-use enforcement
    if token_data["used"]:
        return {"status": 400, "error": "Token already used"}

    # Password policy
    if len(new_password) < 8:
        return {"status": 400, "error": "Password too short"}

    # Mark token as used (single-use enforcement)
    token_data["used"] = True

    # Update password
    email = token_data["email"]
    _users[email] = hashlib.sha256(new_password.encode()).hexdigest()

    return {"status": 200, "message": "Password updated successfully"}
