from datetime import datetime
from enum import Enum as PyEnum
import re
from sqlalchemy import (
    Column,
    Integer,
    String,
    Text,
    DateTime,
    Enum,
    ForeignKey,
    CHAR,
    VARCHAR,
    func,
    text,
    JSON,
)
from sqlalchemy.orm import relationship
from pydantic import BaseModel, EmailStr, field_validator
from .connection import Base


# ---------- ENUM 정의 ----------
class UserStatus(PyEnum):
    pending = "pending"
    active = "active"
    suspended = "suspended"
    revoked = "revoked"


class SessionStatus(PyEnum):
    active = "active"
    revoked = "revoked"
    expired = "expired"


# ---------- SQLAlchemy Models ----------
class Users(Base):
    __tablename__ = "users"

    idx = Column(Integer, primary_key=True, autoincrement=True)
    id = Column(String(50), unique=True, nullable=False)
    handle = Column(String(50), unique=True, nullable=False)
    username = Column(String(100), nullable=False)
    email = Column(String(255), unique=True, nullable=False)
    password = Column(String(255), nullable=False)
    status = Column(Enum(UserStatus), default=UserStatus.pending, nullable=False)
    created_at = Column(
        DateTime, server_default=func.current_timestamp(), nullable=False
    )
    deleted_at = Column(DateTime, nullable=True)

    # relationships
    sessions = relationship("Sessions", back_populates="user")


class Sessions(Base):
    __tablename__ = "sessions"

    id = Column(Integer, primary_key=True, autoincrement=True)
    session_token = Column(CHAR(64), unique=True, nullable=False)
    user_idx = Column(Integer, ForeignKey("users.idx"), nullable=False)
    status = Column(Enum(SessionStatus), default=SessionStatus.active, nullable=False)
    data = Column(JSON, nullable=True)
    created_at = Column(
        DateTime, server_default=func.current_timestamp(), nullable=False
    )
    expires_at = Column(DateTime, nullable=True)
    last_accessed_at = Column(DateTime, nullable=True)
    ip_address = Column(VARCHAR(45), nullable=False)
    user_agent = Column(VARCHAR(512), nullable=False)

    # relationships
    user = relationship("Users", back_populates="sessions")


# ---------- Pydantic Schemas ----------


class UserCreate(BaseModel):
    id: str
    handle: str
    username: str
    email: EmailStr
    password: str

    @field_validator("id")
    def validate_id(cls, v):
        if not re.fullmatch(r"^[A-Za-z0-9]+$", v):
            raise ValueError("id must contain only English letters and numbers")
        return v

    @field_validator("handle")
    def validate_(cls, v):
        if not re.fullmatch(r"^[A-Za-z0-9._]+$", v):
            raise ValueError("id must contain only English letters and numbers")
        return v


class UserPatch(BaseModel):
    id: str | None
    handle: str | None
    username: str | None
    password: str | None

    @field_validator("id")
    def validate_id(cls, v):
        if not re.fullmatch(r"^[A-Za-z0-9]+$", v):
            raise ValueError("id must contain only English letters and numbers")
        return v

    @field_validator("handle")
    def validate_(cls, v):
        if not re.fullmatch(r"^[A-Za-z0-9._]+$", v):
            raise ValueError("id must contain only English letters and numbers")
        return v


class UserResponse(BaseModel):
    idx: int
    id: str
    handle: str
    username: str
    email: EmailStr
    status: UserStatus
    created_at: datetime

    model_config = {
        "from_attributes": True,
        "use_enum_values": True,
    }


class SessionCreate(BaseModel):
    identifier: str
    password: str


class SessionResponse(BaseModel):
    session_token: str
    user_idx: int
    data: dict
    status: SessionStatus
    created_at: datetime
    expires_at: datetime
    last_accessed_at: str | None
    ip_address: str
    user_agent: str

    model_config = {
        "from_attributes": True,
        "use_enum_values": True,
    }


class VerificationEmailCreate(BaseModel):
    user_idx: int
    email: EmailStr


# if status == 'revoked, then response will be 404.
