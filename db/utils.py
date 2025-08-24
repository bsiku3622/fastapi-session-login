import secrets
import string

from fastapi import Request

from db.models import SessionStatus, Sessions, UserStatus, Users
from responses.auth_responses import (
    SESSION_EXPIRED,
    SESSION_NOT_FOUND,
    USER_IS_PENDING,
    USER_IS_SUSPENDED,
)

from sqlalchemy.orm import Session as SQLSession


def random_string(length=16):
    return "".join(
        secrets.choice(string.ascii_letters + string.digits) for _ in range(length)
    )


def get_session_by_req(request: Request, db: SQLSession):
    session_token = request.cookies.get("session_token")

    if not session_token:
        raise SESSION_NOT_FOUND

    session = (
        db.query(Sessions)
        .join(Sessions.user)
        .filter(
            Sessions.session_token == session_token,
            Sessions.status != SessionStatus.revoked,
            Users.status != UserStatus.revoked,
        )
        .first()
    )

    if not session:
        raise SESSION_NOT_FOUND

    if session.status == SessionStatus.expired:
        raise SESSION_EXPIRED

    if session.user.status == UserStatus.pending:
        raise USER_IS_PENDING

    if session.user.status == UserStatus.suspended:
        raise USER_IS_SUSPENDED

    return session


def get_session_by_token(session_token: str, db: SQLSession):
    session = (
        db.query(Sessions)
        .join(Sessions.user)
        .filter(
            Sessions.session_token == session_token,
            Sessions.status != SessionStatus.revoked,
            Users.status != UserStatus.revoked,
        )
        .first()
    )
    if not session:
        raise SESSION_NOT_FOUND

    if session.status == SessionStatus.expired:
        raise SESSION_EXPIRED

    if session.user.status == UserStatus.pending:
        raise USER_IS_PENDING

    if session.user.status == UserStatus.suspended:
        raise USER_IS_SUSPENDED

    return session
