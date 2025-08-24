from datetime import datetime, timedelta, timezone
import json
from fastapi import (
    APIRouter,
    Depends,
    Request,
    Response,
    HTTPException,
    BackgroundTasks,
)
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from sqlalchemy import or_
from db.connection import get_db
from db.models import (
    SessionResponse,
    SessionStatus,
    UserResponse,
    UserStatus,
    Users,
    Sessions,
    UserCreate,
    SessionCreate,
    VerificationEmailCreate,
)
from sqlalchemy.orm import Session as SQLSession

from db.utils import get_session_by_token, random_string, get_session_by_req
from responses.auth_responses import (
    EMAIL_ALREADY_VERIFIED,
    INVALID_PASSWORD,
    SESSION_EXPIRED,
    SESSION_NOT_FOUND,
    USER_IS_PENDING,
    USER_IS_SUSPENDED,
    USER_NOT_FOUND,
)

from os import getenv
import smtplib
from email.message import EmailMessage

router = APIRouter()

ph = PasswordHasher()

email_verification_tokens = {}


def send_verification_email(user_idx: int, token: str, email):
    html_content = f"""
        <html>
        <body>
            <h1>Welcome to Our Service</h1>
            <p>To verify your email, please click the link.</p>
            <a href="http://localhost:8080/auth/email-verifications?user_idx={user_idx}&token={token}">Verify Email</a>
            <p>If you didn't send the verification email, don't click the link and ignore this mail.</p>
            <p>Email Token will expire after 1 hours</p>
        </body>
        </html>
    """

    msg = EmailMessage()
    msg["Subject"] = "서비스 이메일 인증"
    msg["From"] = "no-reply@zevoers.dev"
    msg["To"] = email
    msg.add_alternative(html_content, subtype="html")

    with smtplib.SMTP("smtp.gmail.com", 587) as server:
        server.starttls()
        server.login(getenv("EMAIL_ID"), getenv("EMAIL_PW"))
        server.send_message(msg)


@router.post("/email-verifications")
def create_email_verifications(
    data: VerificationEmailCreate,
    db: SQLSession = Depends(get_db),
    background_tasks: BackgroundTasks = BackgroundTasks(),
):
    try:
        user = (
            db.query(Users)
            .filter(
                Users.email == data.email,
                Users.idx == data.user_idx,
                Users.status != UserStatus.revoked,
            )
            .first()
        )
        if not user:
            raise USER_NOT_FOUND
        if user.status == UserStatus.suspended:
            raise USER_IS_SUSPENDED
        if user.status == UserStatus.active:
            raise EMAIL_ALREADY_VERIFIED

        token = (random_string(48) + str(int(datetime.now().timestamp()) * 1000000),)

        email_verification_tokens[data.user_idx] = {
            "token": token,
            "expires_at": datetime.now(timezone.utc) + timedelta(hours=1),
        }
        background_tasks.add_task(
            send_verification_email, data.user_idx, token, data.email
        )
        return {"message": "Verification email sent successfully"}
    except HTTPException:
        db.rollback()
        raise
    except Exception as e:
        db.rollback()
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/email-verifications")
def get_email_vefications(user_idx: int, token: str, db: SQLSession = Depends(get_db)):
    try:
        data = email_verification_tokens.get(user_idx)
        if not data:
            raise HTTPException(
                status_code=400, detail="Unvalid email verification token"
            )

        user = db.query(Users).filter(Users.idx == user_idx).first()
        if not user or user.status == UserStatus.revoked:
            raise USER_NOT_FOUND
        if user.status == UserStatus.suspended:
            raise USER_IS_SUSPENDED
        if user.status == UserStatus.active:
            raise EMAIL_ALREADY_VERIFIED

        user.status = UserStatus.active
        db.commit()

        del email_verification_tokens[user_idx]

        return {"message": "Email verified successfully"}
    except HTTPException:
        db.rollback()
        raise
    except Exception as e:
        db.rollback()
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/sessions")
def create_session(
    data: SessionCreate,
    response: Response,
    request: Request,
    db: SQLSession = Depends(get_db),
):
    try:
        user: Users = (
            db.query(Users)
            .filter(
                or_(
                    Users.email == data.identifier,
                    Users.id == data.identifier,
                    Users.handle == data.identifier,
                ),
                Users.status != UserStatus.revoked,
            )
            .first()
        )

        if not user:
            raise USER_NOT_FOUND
        if user.status == UserStatus.pending:
            raise USER_IS_PENDING
        if user.status == UserStatus.suspended:
            raise USER_IS_SUSPENDED

        try:
            ph.verify(user.password, data.password)
        except VerifyMismatchError:
            raise INVALID_PASSWORD

        if ph.check_needs_rehash(user.password):
            user.password = ph.hash(data.password)
            db.commit()

        session: Sessions = Sessions(
            session_token=random_string(48)
            + str(int(datetime.now().timestamp() * 100000)),
            user_idx=user.idx,
            data={
                "idx": user.idx,
                "id": user.id,
                "handle": user.handle,
                "username": user.username,
                "email": user.email,
                "status": user.status.value,
                "created_at": user.created_at.isoformat(),
            },
            expires_at=datetime.now(timezone.utc) + timedelta(days=30),
            ip_address=request.client.host,
            user_agent=request.headers.get("User-Agent"),
        )
        db.add(session)
        db.commit()
        db.refresh(session)

        response.set_cookie(
            key="session_token",
            value=session.session_token,
            httponly=True,
            secure=True,
            samesite="lax",
            max_age=30 * 24 * 60 * 60,
        )
        return {"message": "Created session successfully"}
    except HTTPException:
        db.rollback()
        raise
    except Exception as e:
        db.rollback()
        return HTTPException(status_code=500, detail=str(e))


@router.delete("/sessions")
def delete_sessions(request: Request, db: SQLSession = Depends(get_db)):

    session = get_session_by_req(request, db)

    db.query(Sessions).filter(
        Sessions.user_idx == session.user_idx,
        Sessions.status != SessionStatus.revoked,
    ).update({Sessions.status: SessionStatus.revoked}, synchronize_session=False)
    db.commit()

    return {"message": "Deleted all sessions successfully"}


@router.get("/sessions/me", response_model=SessionResponse)
def get_my_session(
    request: Request,
    db: SQLSession = Depends(get_db),
):
    return get_session_by_req(request, db)


@router.patch("/sessions/me/extend")
def get_session(
    request: Request,
    response: Response,
    db: SQLSession = Depends(get_db),
):
    try:
        session = get_session_by_req(request, db)
        session.expires_at = datetime.now(timezone.utc) + timedelta(days=30)
        db.commit()
        response.set_cookie(
            key="session_token",
            value=session.session_token,
            httponly=True,
            secure=True,
            samesite="lax",
            max_age=30 * 24 * 60 * 60,
        )
        return {"message": "Session extended successfully"}
    except HTTPException:
        db.rollback()
        raise
    except Exception as e:
        db.rollback()
        return HTTPException(status_code=500, detail=str(e))


@router.get("/sessions/{session_token}", response_model=SessionResponse)
def get_session(
    session_token: str,
    db: SQLSession = Depends(get_db),
):
    return get_session_by_token(session_token, db)


@router.delete("/sessions/{session_token}")
def delete_sessions(
    session_token: str, request: Request, db: SQLSession = Depends(get_db)
):

    try:
        get_session_by_req(request, db)

        session = get_session_by_token(session_token, db)

        session.status = SessionStatus.revoked
        db.commit()

        return {"message": "Deleted session successfully"}
    except HTTPException:
        db.rollback()
        raise
    except Exception as e:
        db.rollback()
        return HTTPException(status_code=500, detail=str(e))
