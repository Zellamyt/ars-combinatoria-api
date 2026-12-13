from __future__ import annotations
import enum
from datetime import datetime, timezone
from sqlalchemy import String, Integer, Float, Boolean, DateTime, ForeignKey, Enum, JSON
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base


class UserRole(str, enum.Enum):
    STUDENT = "STUDENT"
    TEACHER = "TEACHER"


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    username: Mapped[str] = mapped_column(String(50), unique=True, index=True)
    full_name: Mapped[str] = mapped_column(String(120))
    hashed_password: Mapped[str] = mapped_column(String(255))
    role: Mapped[UserRole] = mapped_column(Enum(UserRole), default=UserRole.STUDENT)
    group_id: Mapped[int | None] = mapped_column(ForeignKey("groups.id"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

    # Ігровий прогрес (основні показники для MainHub)
    xp: Mapped[int] = mapped_column(Integer, default=0)
    stars: Mapped[int] = mapped_column(Integer, default=0)
    mana_drops: Mapped[int] = mapped_column(Integer, default=0)
    unlocked_level: Mapped[int] = mapped_column(Integer, default=1)

    group: Mapped["Group | None"] = relationship("Group", back_populates="students", foreign_keys=[group_id])
    attempts: Mapped[list["AttemptLog"]] = relationship("AttemptLog", back_populates="user")


class Group(Base):
    __tablename__ = "groups"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    name: Mapped[str] = mapped_column(String(100))
    join_code: Mapped[str] = mapped_column(String(16), unique=True, index=True)
    teacher_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

    teacher: Mapped["User"] = relationship("User", foreign_keys=[teacher_id])
    students: Mapped[list["User"]] = relationship("User", back_populates="group", foreign_keys=[User.group_id])


class AttemptLog(Base):
    __tablename__ = "attempt_logs"

    id: Mapped[int] = mapped_column(primary_key=True, index=True)
    event_uuid: Mapped[str] = mapped_column(String(64), unique=True, index=True)  # Захист від дублікатів при офлайн-синхронізації
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    topic: Mapped[str] = mapped_column(String(64))  # Напр.: "Graphs", "BooleanLogic", "Combinatorics"
    level_id: Mapped[int] = mapped_column(Integer)
    seed: Mapped[str | None] = mapped_column(String(32), nullable=True)
    score: Mapped[float] = mapped_column(Float)
    is_passed: Mapped[bool] = mapped_column(Boolean)
    time_spent_sec: Mapped[int] = mapped_column(Integer)
    mistakes_details: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    synced_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

    user: Mapped["User"] = relationship("User", back_populates="attempts")