from datetime import datetime, timezone

from sqlalchemy import DateTime, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from backend.database import Base


class Attack(Base):
    __tablename__ = "attacks"

    id: Mapped[int] = mapped_column(
        Integer,
        primary_key=True,
        index=True
    )

    node_id: Mapped[str] = mapped_column(
        String(100),
        index=True
    )

    source_ip: Mapped[str] = mapped_column(
        String(45),
        index=True
    )

    protocol: Mapped[str] = mapped_column(
        String(20),
        index=True
    )

    service: Mapped[str] = mapped_column(
        String(50)
    )

    endpoint: Mapped[str | None] = mapped_column(
        String(255),
        nullable=True
    )

    method: Mapped[str | None] = mapped_column(
        String(20),
        nullable=True
    )

    payload: Mapped[str | None] = mapped_column(
        Text,
        nullable=True
    )

    attack_type: Mapped[str] = mapped_column(
        String(100),
        default="unknown",
        index=True
    )

    risk_score: Mapped[int] = mapped_column(
        Integer,
        default=0
    )

    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        index=True
    )

    block_hash: Mapped[str | None] = mapped_column(
        String(64),
        nullable=True,
        index=True
    )


class Block(Base):
    __tablename__ = "blocks"

    id: Mapped[int] = mapped_column(
        Integer,
        primary_key=True,
        index=True
    )

    block_index: Mapped[int] = mapped_column(
        Integer,
        unique=True,
        index=True
    )

    attack_id: Mapped[int] = mapped_column(
        Integer,
        unique=True,
        index=True
    )

    previous_hash: Mapped[str] = mapped_column(
        String(64)
    )

    block_hash: Mapped[str] = mapped_column(
        String(64),
        unique=True,
        index=True
    )

    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        index=True
    )