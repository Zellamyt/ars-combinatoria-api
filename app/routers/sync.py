from __future__ import annotations
import json
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db, get_redis
from app.models import AttemptLog, User, UserRole
from app.schemas import SyncBatchRequest
from app.security import get_current_user, verify_godot_hmac

router = APIRouter(prefix="/api/v1/sync", tags=["Client Sync (Godot)"])


@router.post("/batch")
async def sync_offline_attempts(
    payload: SyncBatchRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
    redis=Depends(get_redis),
):
    if current_user.role != UserRole.STUDENT:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Синхронізація доступна лише для студентів")

    # Канонічне представлення списку спроб для перевірки HMAC-підпису
    canonical_data = json.dumps(
        [item.model_dump(mode="json") for item in payload.attempts],
        separators=(",", ":"),
        sort_keys=True,
    )

    # Перевірка HMAC-SHA256 та захист від Replay-атак
    await verify_godot_hmac(
        user_id=current_user.id,
        timestamp=payload.timestamp,
        nonce=payload.nonce,
        payload_canonical=canonical_data,
        received_signature=payload.signature,
        redis=redis,
    )

    synced_count = 0
    for item in payload.attempts:
        # Ідемпотентність: пропускаємо дублікати, якщо клієнт повторно відправив пакет після збою мережі
        dup_check = await db.execute(select(AttemptLog).where(AttemptLog.event_uuid == item.event_uuid))
        if dup_check.scalar_one_or_none():
            continue

        # Перевірка послідовності відкриття рівнів кампанії (ABAC)
        if item.level_id > current_user.unlocked_level:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Рівень {item.level_id} ще не розблоковано для користувача",
            )

        is_passed = item.score >= 60.0
        log_entry = AttemptLog(
            event_uuid=item.event_uuid,
            user_id=current_user.id,
            topic=item.topic,
            level_id=item.level_id,
            seed=item.seed,
            score=item.score,
            is_passed=is_passed,
            time_spent_sec=item.time_spent_sec,
            mistakes_details=item.mistakes_details,
        )
        db.add(log_entry)

        # Нарахування ігрового прогресу
        if is_passed:
            current_user.xp += int(item.score * 2)
            current_user.stars += 3 if item.score >= 90 else (2 if item.score >= 75 else 1)
            current_user.mana_drops += 10
            if item.level_id == current_user.unlocked_level:
                current_user.unlocked_level += 1

        synced_count += 1

    await db.commit()
    await db.refresh(current_user)

    return {
        "status": "synced",
        "processed_records": synced_count,
        "current_progress": {
            "xp": current_user.xp,
            "stars": current_user.stars,
            "mana_drops": current_user.mana_drops,
            "unlocked_level": current_user.unlocked_level,
        },
    }
@router.get("/leaderboard")
async def get_group_leaderboard(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    if not current_user.group_id:
        return {"leaderboard": []}

    stmt = (
        select(User.id, User.full_name, User.xp, User.stars, User.unlocked_level)
        .where(User.group_id == current_user.group_id, User.role == UserRole.STUDENT)
        .order_by(User.xp.desc(), User.stars.desc())
        .limit(20)
    )
    res = await db.execute(stmt)
    return {
        "group_id": current_user.group_id,
        "leaderboard": [
            {
                "rank": idx + 1,
                "full_name": row.full_name,
                "xp": row.xp,
                "stars": row.stars,
                "unlocked_level": row.unlocked_level,
                "is_me": row.id == current_user.id,
            }
            for idx, row in enumerate(res.all())
        ],
    }