from fastapi import APIRouter, Depends, Query
from sqlalchemy import Date, cast, func
from sqlalchemy.orm import Session

from backend.database import get_db
from backend.models import Attack, Block
from backend.services.blockchain_service import verify_chain


router = APIRouter(
    prefix="/dashboard",
    tags=["Dashboard"]
)


@router.get("/stats")
def get_dashboard_stats(
    db: Session = Depends(get_db)
):
    total_attacks = (
        db.query(func.count(Attack.id))
        .scalar()
        or 0
    )

    high_risk_attacks = (
        db.query(func.count(Attack.id))
        .filter(Attack.risk_score >= 70)
        .scalar()
        or 0
    )

    average_risk_score = (
        db.query(func.avg(Attack.risk_score))
        .scalar()
        or 0
    )

    total_blocks = (
        db.query(func.count(Block.id))
        .scalar()
        or 0
    )

    blockchain_valid = verify_chain(db)

    return {
        "total_attacks": total_attacks,
        "high_risk_attacks": high_risk_attacks,
        "average_risk_score": round(
            float(average_risk_score),
            2
        ),
        "blockchain_valid": blockchain_valid,
        "total_blocks": total_blocks
    }


@router.get("/protocols")
def get_protocol_distribution(
    db: Session = Depends(get_db)
):
    results = (
        db.query(
            Attack.protocol,
            func.count(Attack.id).label("count")
        )
        .group_by(Attack.protocol)
        .order_by(func.count(Attack.id).desc())
        .all()
    )

    return [
        {
            "protocol": protocol,
            "count": count
        }
        for protocol, count in results
    ]


@router.get("/attack-types")
def get_attack_type_distribution(
    db: Session = Depends(get_db)
):
    results = (
        db.query(
            Attack.attack_type,
            func.count(Attack.id).label("count")
        )
        .group_by(Attack.attack_type)
        .order_by(func.count(Attack.id).desc())
        .all()
    )

    return [
        {
            "attack_type": attack_type,
            "count": count
        }
        for attack_type, count in results
    ]


@router.get("/risk-distribution")
def get_risk_distribution(
    db: Session = Depends(get_db)
):
    low_risk = (
        db.query(func.count(Attack.id))
        .filter(Attack.risk_score < 30)
        .scalar()
        or 0
    )

    medium_risk = (
        db.query(func.count(Attack.id))
        .filter(
            Attack.risk_score >= 30,
            Attack.risk_score < 70
        )
        .scalar()
        or 0
    )

    high_risk = (
        db.query(func.count(Attack.id))
        .filter(Attack.risk_score >= 70)
        .scalar()
        or 0
    )

    return {
        "low": low_risk,
        "medium": medium_risk,
        "high": high_risk
    }


@router.get("/recent-attacks")
def get_recent_attacks(
    limit: int = Query(
        10,
        ge=1,
        le=100,
        description="Maximum number of recent attacks to return"
    ),
    db: Session = Depends(get_db)
):
    attacks = (
        db.query(Attack)
        .order_by(Attack.timestamp.desc())
        .limit(limit)
        .all()
    )

    return [
        {
            "id": attack.id,
            "node_id": attack.node_id,
            "source_ip": attack.source_ip,
            "protocol": attack.protocol,
            "service": attack.service,
            "attack_type": attack.attack_type,
            "risk_score": attack.risk_score,
            "timestamp": attack.timestamp,
            "block_hash": attack.block_hash
        }
        for attack in attacks
    ]


@router.get("/attack-timeline")
def get_attack_timeline(
    db: Session = Depends(get_db)
):
    results = (
        db.query(
            func.date(Attack.timestamp).label("date"),
            func.count(Attack.id).label("count")
        )
        .group_by(func.date(Attack.timestamp))
        .order_by(func.date(Attack.timestamp).asc())
        .all()
    )

    return [
        {
            "date": date,
            "count": count
        }
        for date, count in results
    ]