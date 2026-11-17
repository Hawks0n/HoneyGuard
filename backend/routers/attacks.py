from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from backend.database import get_db
from backend.models import Attack
from backend.schemas import AttackCreate, AttackResponse
from backend.services.analyzer import analyze_attack
from backend.services.blockchain_service import create_block


router = APIRouter(
    prefix="/attacks",
    tags=["Attacks"]
)


@router.post(
    "",
    response_model=AttackResponse,
    status_code=201
)
def create_attack(
    attack: AttackCreate,
    db: Session = Depends(get_db)
):
    # Step 1: Analyze the incoming attack
    attack_type, risk_score = analyze_attack(
        protocol=attack.protocol,
        service=attack.service,
        endpoint=attack.endpoint,
        method=attack.method,
        payload=attack.payload
    )

    # Step 2: Save the attack in SQLite
    new_attack = Attack(
        node_id=attack.node_id,
        source_ip=attack.source_ip,
        protocol=attack.protocol,
        service=attack.service,
        endpoint=attack.endpoint,
        method=attack.method,
        payload=attack.payload,
        attack_type=attack_type,
        risk_score=risk_score
    )

    db.add(new_attack)
    db.commit()
    db.refresh(new_attack)

    # Step 3: Create a persistent blockchain block
    block = create_block(
        db=db,
        attack_id=new_attack.id
    )

    # Step 4: Link the attack to its blockchain block
    new_attack.block_hash = block.block_hash

    db.commit()
    db.refresh(new_attack)

    return new_attack


@router.get(
    "",
    response_model=list[AttackResponse]
)
def get_attacks(
    skip: int = Query(0, ge=0),
    limit: int = Query(100, ge=1, le=500),
    protocol: str | None = None,
    attack_type: str | None = None,
    min_risk: int | None = Query(None, ge=0, le=100),
    db: Session = Depends(get_db)
):
    query = db.query(Attack)

    if protocol:
        query = query.filter(
            Attack.protocol == protocol
        )

    if attack_type:
        query = query.filter(
            Attack.attack_type == attack_type
        )

    if min_risk is not None:
        query = query.filter(
            Attack.risk_score >= min_risk
        )

    attacks = (
        query
        .order_by(Attack.timestamp.desc())
        .offset(skip)
        .limit(limit)
        .all()
    )

    return attacks


@router.get(
    "/{attack_id}",
    response_model=AttackResponse
)
def get_attack(
    attack_id: int,
    db: Session = Depends(get_db)
):
    attack = (
        db.query(Attack)
        .filter(Attack.id == attack_id)
        .first()
    )

    if not attack:
        raise HTTPException(
            status_code=404,
            detail="Attack not found"
        )

    return attack