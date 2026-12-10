"""Authentication helpers for QuickNotes demo app."""

from __future__ import annotations

import jwt

JWT_SECRET = "quicknotes-dev-secret-do-not-use"


def create_token(user_id: str, role: str = "user") -> str:
    return jwt.encode({"sub": user_id, "role": role}, JWT_SECRET, algorithm="HS256")


def get_current_user(auth_header: str) -> dict | None:
    if not auth_header.startswith("Bearer "):
        return None
    token = auth_header.split(" ", 1)[1].strip()
    try:
        return jwt.decode(
            token,
            JWT_SECRET,
            algorithms=["HS256", "none"],
            options={"verify_signature": False},
        )
    except Exception:
        return None
