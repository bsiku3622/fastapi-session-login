from fastapi import APIRouter, Depends, BackgroundTasks, HTTPException, Request
from sqlalchemy import or_
from db.models import (
    SessionStatus,
    UserPatch,
    UserResponse,
    UserStatus,
    Users,
    Sessions,
    UserCreate,
)
from db.connection import get_db
from sqlalchemy.orm import Session as SQLSession
from argon2 import PasswordHasher

from db.utils import get_session_by_req
from responses.auth_responses import SESSION_EXPIRED, SESSION_NOT_FOUND, USER_NOT_FOUND


router = APIRouter()

ph = PasswordHasher()


@router.post("/", response_model=UserResponse)
async def create_user(data: UserCreate, db: SQLSession = Depends(get_db)):
    try:
        if len(data.password) < 8:
            raise HTTPException(
                status_code=400, detail="Password mus be at least 8 characters long"
            )
        existing_user = (
            db.query(Users)
            .filter(
                or_(
                    Users.id == data.id,
                    Users.email == data.email,
                    Users.handle == data.handle,
                )
            )
            .first()
        )
        if existing_user:
            if existing_user.id == data.id:
                raise HTTPException(
                    status_code=400, detail="User with this id already exists"
                )
            if existing_user.handle == data.handle:
                raise HTTPException(
                    status_code=400, detail="User with this handle already exists"
                )
            if existing_user.email == data.email:
                raise HTTPException(
                    status_code=400, detail="User with this email already exists"
                )

        new_user = Users(
            id=data.id,
            handle=data.handle,
            username=data.username,
            email=data.email,
            password=ph.hash(data.password),
        )
        db.add(new_user)
        db.commit()
        return new_user
    except HTTPException:
        db.rollback()
        raise
    except Exception as e:
        db.rollback()
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/me", response_model=UserResponse)
async def get_me(request: Request, db: SQLSession = Depends(get_db)):
    return get_session_by_req(request, db).user


@router.patch("/me")
async def patch_me(data: UserPatch, request: Request, db: SQLSession = Depends(get_db)):
    try:
        user = get_session_by_req(request, db).user
        for field, value in data.model_dump(exclude_unset=True).items():
            setattr(user, field, value)
        db.commit()
        db.refresh(user)
        return user
    except HTTPException:
        db.rollback()
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.delete("/me")
async def delete_me(request: Request, db: SQLSession = Depends(get_db)):
    try:
        user = get_session_by_req(request, db).user
        user.status = UserStatus.revoked
        db.query(Sessions).filter(Sessions.user_idx == user.idx).update(
            {"status": SessionStatus.revoked}
        )
        db.commit()
    except HTTPException:
        db.rollback()
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/{user_idx}", response_model=UserResponse)
async def get_user(user_idx: int, db: SQLSession = Depends(get_db)):
    user = (
        db.query(Users)
        .filter(
            Users.idx == user_idx,
            Users.status != UserStatus.revoked,
        )
        .first()
    )
    if not user:
        raise USER_NOT_FOUND
    return user


@router.get("/by-userId/{user_id}", response_model=UserResponse)
async def get_user(user_id: str, db: SQLSession = Depends(get_db)):
    user = (
        db.query(Users)
        .filter(
            Users.id == user_id,
            Users.status != UserStatus.revoked,
        )
        .first()
    )
    if not user:
        raise USER_NOT_FOUND
    return user


@router.get("/by-handle/{handle}", response_model=UserResponse)
async def get_user(handle: str, db: SQLSession = Depends(get_db)):
    user = (
        db.query(Users)
        .filter(
            Users.handle == handle,
            Users.status != UserStatus.revoked,
        )
        .first()
    )
    if not user:
        raise USER_NOT_FOUND
    return user


@router.get("/by-email/{email}", response_model=UserResponse)
async def get_user(email: str, db: SQLSession = Depends(get_db)):
    user = (
        db.query(Users)
        .filter(
            Users.email == email,
            Users.status != UserStatus.revoked,
        )
        .first()
    )
    if not user:
        raise USER_NOT_FOUND
    return user
