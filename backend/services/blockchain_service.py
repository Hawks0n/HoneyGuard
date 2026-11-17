import hashlib
import json
from datetime import datetime, timezone

from sqlalchemy.orm import Session

from backend.models import Block


def normalize_timestamp(timestamp: datetime) -> datetime:
    """
    Normalize timestamps to UTC so hashing remains consistent
    before and after SQLite storage/retrieval.
    """
    if timestamp.tzinfo is None:
        return timestamp.replace(tzinfo=timezone.utc)

    return timestamp.astimezone(timezone.utc)


def calculate_hash(
    block_index: int,
    attack_id: int,
    timestamp: datetime,
    previous_hash: str
) -> str:
    """
    Generate a deterministic SHA-256 hash for a blockchain block.
    """

    normalized_timestamp = normalize_timestamp(timestamp)

    block_data = {
        "block_index": block_index,
        "attack_id": attack_id,
        "timestamp": normalized_timestamp.isoformat(),
        "previous_hash": previous_hash
    }

    encoded_data = json.dumps(
        block_data,
        sort_keys=True,
        separators=(",", ":")
    ).encode("utf-8")

    return hashlib.sha256(encoded_data).hexdigest()


def get_or_create_genesis_block(db: Session) -> Block:
    """
    Return the genesis block if it exists.
    Otherwise, create and store it.
    """

    genesis_block = (
        db.query(Block)
        .filter(Block.block_index == 0)
        .first()
    )

    if genesis_block:
        return genesis_block

    timestamp = datetime.now(timezone.utc)

    genesis_hash = calculate_hash(
        block_index=0,
        attack_id=0,
        timestamp=timestamp,
        previous_hash="0"
    )

    genesis_block = Block(
        block_index=0,
        attack_id=0,
        previous_hash="0",
        block_hash=genesis_hash,
        timestamp=timestamp
    )

    db.add(genesis_block)
    db.commit()
    db.refresh(genesis_block)

    return genesis_block


def create_block(
    db: Session,
    attack_id: int
) -> Block:
    """
    Create a new blockchain block linked to the latest block.
    """

    get_or_create_genesis_block(db)

    latest_block = (
        db.query(Block)
        .order_by(Block.block_index.desc())
        .first()
    )

    new_block_index = latest_block.block_index + 1
    timestamp = datetime.now(timezone.utc)
    previous_hash = latest_block.block_hash

    new_block_hash = calculate_hash(
        block_index=new_block_index,
        attack_id=attack_id,
        timestamp=timestamp,
        previous_hash=previous_hash
    )

    new_block = Block(
        block_index=new_block_index,
        attack_id=attack_id,
        previous_hash=previous_hash,
        block_hash=new_block_hash,
        timestamp=timestamp
    )

    db.add(new_block)
    db.commit()
    db.refresh(new_block)

    return new_block


def verify_chain(db: Session) -> bool:
    """
    Verify:
    1. Genesis block is valid.
    2. Every block's stored hash matches its recalculated hash.
    3. Every block points to the previous block.
    4. Block indexes are sequential.
    """

    blocks = (
        db.query(Block)
        .order_by(Block.block_index.asc())
        .all()
    )

    # An empty blockchain is considered valid.
    if not blocks:
        return True

    genesis_block = blocks[0]

    # Validate genesis structure.
    if genesis_block.block_index != 0:
        return False

    if genesis_block.previous_hash != "0":
        return False

    # Validate every block.
    for index, block in enumerate(blocks):

        recalculated_hash = calculate_hash(
            block_index=block.block_index,
            attack_id=block.attack_id,
            timestamp=block.timestamp,
            previous_hash=block.previous_hash
        )

        if block.block_hash != recalculated_hash:
            return False

        # Genesis has no previous block.
        if index == 0:
            continue

        previous_block = blocks[index - 1]

        # Verify the blockchain link.
        if block.previous_hash != previous_block.block_hash:
            return False

        # Verify sequential block numbering.
        if block.block_index != previous_block.block_index + 1:
            return False

    return True