from __future__ import annotations
from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db, get_redis
from app.models import Group, User, UserRole
from app.schemas import TokenResponse, UserProfileResponse, UserRegister
from app.security import (
    create_access_token,
    get_current_user,
    hash_password,
    oauth2_scheme,
    verify_password,
)

router = APIRouter(prefix="/api/v1/auth", tags=["Authentication"])


@router.post("/register", response_model=UserProfileResponse, status_code=status.HTTP_201_CREATED)
async def register_user(data: UserRegister, db: AsyncSession = Depends(get_db)):
    # Перевірка унікальності логіна
    existing = await db.execute(select(User).where(User.username == data.username))
    if existing.scalar_one_or_none():
        raise HTTPException(status_code=400, detail="Користувач із таким логіном вже існує")

    group_id = None
    if data.role == UserRole.STUDENT and data.join_code:
        group_res = await db.execute(select(Group).where(Group.join_code == data.join_code))
        group = group_res.scalar_one_or_none()
        if not group:
            raise HTTPException(status_code=400, detail="Недійсний код навчальної групи")
        group_id = group.id

    new_user = User(
        username=data.username,
        full_name=data.full_name,
        hashed_password=hash_password(data.password),
        role=data.role,
        group_id=group_id,
    )
    db.add(new_user)
    await db.commit()
    await db.refresh(new_user)
    return new_user


@router.post("/login", response_model=TokenResponse)
async def login(
    request: Request,
    form_data: OAuth2PasswordRequestForm = Depends(),
    db: AsyncSession = Depends(get_db),
    redis=Depends(get_redis),
):
    # Rate Limiting: не більше 5 спроб входу за хвилину з однієї IP (ПР №6, ПР №8)
    client_ip = request.client.host if request.client else "unknown"
    rate_key = f"login_attempts:{client_ip}"
    attempts = await redis.incr(rate_key)
    if attempts == 1:
        await redis.expire(rate_key, 60)
    if attempts > 5:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Забагато спроб входу. Спробуйте через 1 хвилину.",
        )

    result = await db.execute(select(User).where(User.username == form_data.username))
    user = result.scalar_one_or_none()

    if not user or not verify_password(form_data.password, user.hashed_password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Невірний логін або пароль",
        )

    # Успішний вхід — скидаємо лічильник невдалих спроб
    await redis.delete(rate_key)
    token = create_access_token(user_id=user.id, role=user.role.value)
    return TokenResponse(access_token=token)


@router.get("/me", response_model=UserProfileResponse)
async def get_my_profile(current_user: User = Depends(get_current_user)):
    return current_user


@router.post("/logout")
async def logout(token: str = Depends(oauth2_scheme), redis=Depends(get_redis)):
    # Додаємо токен до Blacklist у Redis на 15 хвилин (час життя Access JWT)
    await redis.setex(f"blacklist:{token}", 900, "revoked")
    return {"message": "Сесію успішно завершено"}