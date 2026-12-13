from __future__ import annotations
from pydantic import BaseModel, Field, field_validator
from app.models import UserRole


class UserRegister(BaseModel):
    username: str = Field(..., min_length=3, max_length=50, pattern=r"^[a-zA-Z0-9_.-]+$")
    full_name: str = Field(..., min_length=2, max_length=120)
    password: str = Field(..., min_length=8, max_length=128)
    role: UserRole = UserRole.STUDENT
    join_code: str | None = Field(default=None, max_length=16)


class UserProfileResponse(BaseModel):
    id: int
    username: str
    full_name: str
    role: UserRole
    group_id: int | None
    xp: int
    stars: int
    mana_drops: int
    unlocked_level: int

    model_config = {"from_attributes": True}


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"


class GroupCreate(BaseModel):
    name: str = Field(..., min_length=2, max_length=100)


class GroupResponse(BaseModel):
    id: int
    name: str
    join_code: str
    teacher_id: int

    model_config = {"from_attributes": True}


class AttemptSyncItem(BaseModel):
    event_uuid: str = Field(..., min_length=8, max_length=64)
    topic: str = Field(..., min_length=2, max_length=64)
    level_id: int = Field(..., ge=1, le=100)
    seed: str | None = Field(default=None, pattern=r"^[a-zA-Z0-9_-]{1,32}$")
    score: float = Field(..., ge=0.0, le=100.0)
    time_spent_sec: int = Field(..., ge=1, le=7200)
    mistakes_details: dict | None = None

    @field_validator("time_spent_sec")
    @classmethod
    def check_sanity_time(cls, v: int) -> int:
        # Захист від аномально швидкого проходження (Sanity Check)
        if v < 3:
            raise ValueError("Час проходження рівня менший за мінімально можливий поріг (3 сек)")
        return v


class SyncBatchRequest(BaseModel):
    timestamp: int
    nonce: str = Field(..., min_length=8, max_length=64)
    signature: str = Field(..., min_length=64, max_length=64)
    attempts: list[AttemptSyncItem] = Field(..., min_length=1, max_length=50)