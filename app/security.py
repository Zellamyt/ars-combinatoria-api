from __future__ import annotations
import hmac
import hashlib
import time
from datetime import datetime, timedelta, timezone
from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from jose import JWTError, jwt
from pwdlib import PasswordHash
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.database import get_db, get_redis
from app.models import User, UserRole

# Хешування паролів за сучасним стандартом Argon2id (ПР №6, ПР №7)
password_hash = PasswordHash.recommended()
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/v1/auth/login")


def hash_password(password: str) -> str:
    return password_hash.hash(password)


def verify_password(plain_password: str, hashed_password: str) -> bool:
    return password_hash.verify(plain_password, hashed_password)


def create_access_token(user_id: int, role: str) -> str:
    expire = datetime.now(timezone.utc) + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    payload = {
        "sub": str(user_id),
        "role": role,
        "exp": expire
    }
    return jwt.encode(payload, settings.JWT_SECRET_KEY, algorithm=settings.JWT_ALGORITHM)


async def get_current_user(
    token: str = Depends(oauth2_scheme),
    db: AsyncSession = Depends(get_db),
    redis=Depends(get_redis)
) -> User:
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Недійсний або прострочений токен доступу",
        headers={"WWW-Authenticate": "Bearer"},
    )
    # Перевірка, чи токен не в чорному списку (після Logout)
    if await redis.get(f"blacklist:{token}"):
        raise credentials_exception

    try:
        payload = jwt.decode(token, settings.JWT_SECRET_KEY, algorithms=[settings.JWT_ALGORITHM])
        user_id: str | None = payload.get("sub")
        if user_id is None:
            raise credentials_exception
    except JWTError:
        raise credentials_exception

    result = await db.execute(select(User).where(User.id == int(user_id)))
    user = result.scalar_one_or_none()
    if user is None:
        raise credentials_exception
    return user


# RBAC: Доступ виключно для викладачів (ПР №6)
async def require_teacher(current_user: User = Depends(get_current_user)) -> User:
    if current_user.role != UserRole.TEACHER:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Доступ заборонено: потрібна роль викладача (TEACHER)"
        )
    return current_user


# Перевірка цілісності пакета синхронізації від Godot (HMAC-SHA256 + Anti-Replay)
async def verify_godot_hmac(
    user_id: int,
    timestamp: int,
    nonce: str,
    payload_canonical: str,
    received_signature: str,
    redis
) -> None:
    # 1. Захист від застарілих пакетів (вікно валідності — 5 хвилин)
    current_ts = int(time.time())
    if abs(current_ts - timestamp) > 300:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Часова мітка пакета застаріла")

    # 2. Захист від Replay-атак (повторної відправки перехопленого пакета)
    nonce_key = f"sync_nonce:{user_id}:{nonce}"
    if await redis.get(nonce_key):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Виявлено повторну відправку пакета (Replay Attack)")

    # 3. Перевірка HMAC-SHA256 підпису
    message = f"{user_id}:{timestamp}:{nonce}:{payload_canonical}".encode("utf-8")
    expected_signature = hmac.new(
        settings.HMAC_SYNC_SECRET.encode("utf-8"),
        message,
        hashlib.sha256
    ).hexdigest()

    if not hmac.compare_digest(expected_signature, received_signature):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Невірний криптографічний підпис пакета (HMAC)")

    # Зберігаємо nonce у Redis на 10 хвилин
    await redis.setex(nonce_key, 600, "used")