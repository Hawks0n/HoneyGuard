from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from backend.database import get_db
from backend.models import Block
from backend.services.blockchain_service import verify_chain


router = APIRouter(
    prefix="/blockchain",
    tags=["Blockchain"]
)


@router.get("/verify")
def verify_blockchain(
    db: Session = Depends(get_db)
):
    is_valid = verify_chain(db)

    total_blocks = db.query(Block).count()

    if is_valid:
        return {
            "valid": True,
            "message": "Blockchain integrity verified",
            "total_blocks": total_blocks
        }

    return {
        "valid": False,
        "message": "Blockchain integrity check failed",
        "total_blocks": total_blocks
    }
@router.get("/blocks")
def get_blocks(
    db: Session = Depends(get_db)
):
    blocks = (
        db.query(Block)
        .order_by(Block.block_index.asc())
        .all()
    )

    return [
        {
            "block_index": block.block_index,
            "attack_id": block.attack_id,
            "previous_hash": block.previous_hash,
            "block_hash": block.block_hash,
            "timestamp": block.timestamp
        }
        for block in blocks
    ]