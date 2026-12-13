from __future__ import annotations
import csv
import io
import secrets
from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import StreamingResponse
from openpyxl import Workbook
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.models import AttemptLog, Group, User
from app.schemas import GroupCreate, GroupResponse
from app.security import require_teacher

router = APIRouter(prefix="/api/v1/teacher", tags=["Teacher Dashboard"])


# Санітизація рядків для захисту від CSV / Formula Injection (ПР №5, ПР №8)
def sanitize_spreadsheet_cell(value: str) -> str:
    if value and value[0] in ("=", "+", "-", "@", "\t", "\r"):
        return f"'{value}"
    return value


# ABAC-перевірка права власності викладача на групу (захист від IDOR)
async def get_owned_group(group_id: int, teacher: User, db: AsyncSession) -> Group:
    result = await db.execute(select(Group).where(Group.id == group_id))
    group = result.scalar_one_or_none()
    if not group:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Навчальну групу не знайдено")
    if group.teacher_id != teacher.id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Доступ заборонено: група належить іншому викладачу")
    return group


@router.post("/groups", response_model=GroupResponse, status_code=status.HTTP_201_CREATED)
async def create_group(
    data: GroupCreate,
    teacher: User = Depends(require_teacher),
    db: AsyncSession = Depends(get_db),
):
    join_code = secrets.token_hex(4).upper()  # 8-символьний криптостійкий код приєднання
    new_group = Group(name=data.name, join_code=join_code, teacher_id=teacher.id)
    db.add(new_group)
    await db.commit()
    await db.refresh(new_group)
    return new_group


@router.get("/groups/{group_id}/grades")
async def get_group_grades(
    group_id: int,
    teacher: User = Depends(require_teacher),
    db: AsyncSession = Depends(get_db),
):
    group = await get_owned_group(group_id, teacher, db)
    students_res = await db.execute(select(User).where(User.group_id == group.id))
    students = students_res.scalars().all()

    report = []
    for st in students:
        avg_res = await db.execute(select(func.avg(AttemptLog.score)).where(AttemptLog.user_id == st.id))
        avg_score = round(avg_res.scalar() or 0.0, 2)
        report.append({
            "student_id": st.id,
            "full_name": st.full_name,
            "xp": st.xp,
            "unlocked_level": st.unlocked_level,
            "average_score": avg_score,
        })
    return {"group_name": group.name, "join_code": group.join_code, "students": report}


@router.get("/groups/{group_id}/export")
async def export_group_grades(
    group_id: int,
    format: str = Query(default="xlsx", pattern="^(csv|xlsx)$"),
    teacher: User = Depends(require_teacher),
    db: AsyncSession = Depends(get_db),
):
    group = await get_owned_group(group_id, teacher, db)
    students_res = await db.execute(select(User).where(User.group_id == group.id))
    students = students_res.scalars().all()

    headers = ["ID студента", "ПІБ студента", "XP", "Пройдено рівнів", "Середній бал (%)"]
    rows = []
    for st in students:
        avg_res = await db.execute(select(func.avg(AttemptLog.score)).where(AttemptLog.user_id == st.id))
        avg_score = round(avg_res.scalar() or 0.0, 2)
        rows.append([
            st.id,
            sanitize_spreadsheet_cell(st.full_name),  # Екранування потенційних формул Excel
            st.xp,
            st.unlocked_level - 1,
            avg_score,
        ])

    if format == "csv":
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(headers)
        writer.writerows(rows)
        output.seek(0)
        return StreamingResponse(
            iter([output.getvalue().encode("utf-8-sig")]),
            media_type="text/csv",
            headers={"Content-Disposition": f"attachment; filename=group_{group.id}_grades.csv"},
        )

    wb = Workbook()
    ws = wb.active
    ws.title = "Відомість успішності"
    ws.append(headers)
    for row in rows:
        ws.append(row)

    stream = io.BytesIO()
    wb.save(stream)
    stream.seek(0)
    return StreamingResponse(
        stream,
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": f"attachment; filename=group_{group.id}_grades.xlsx"},
    )


@router.get("/groups/{group_id}/analytics")
async def get_group_topic_analytics(
        group_id: int,
        teacher: User = Depends(require_teacher),
        db: AsyncSession = Depends(get_db),
):
    group = await get_owned_group(group_id, teacher, db)

    stmt = (
        select(
            AttemptLog.topic,
            func.count(AttemptLog.id).label("total_attempts"),
            func.round(func.avg(AttemptLog.score), 2).label("avg_score"),
            func.round(func.avg(AttemptLog.time_spent_sec), 1).label("avg_time_sec"),
        )
        .join(User, AttemptLog.user_id == User.id)
        .where(User.group_id == group.id)
        .group_by(AttemptLog.topic)
    )
    res = await db.execute(stmt)
    topics_stats = [
        {
            "topic": row.topic,
            "total_attempts": row.total_attempts,
            "average_score": float(row.avg_score or 0.0),
            "average_time_sec": float(row.avg_time_sec or 0.0),
        }
        for row in res.all()
    ]
    return {"group_id": group.id, "group_name": group.name, "topics": topics_stats}