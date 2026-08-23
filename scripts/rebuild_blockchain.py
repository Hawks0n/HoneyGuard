from backend.database import SessionLocal
from backend.models import Attack, Block
from backend.services.blockchain_service import (
    get_or_create_genesis_block,
    create_block,
    verify_chain,
)


def rebuild_blockchain():
    db = SessionLocal()

    try:
        # Remove only existing blockchain blocks.
        deleted_blocks = db.query(Block).delete()
        db.commit()

        print(f"Deleted {deleted_blocks} existing block(s).")

        # Create a fresh genesis block.
        genesis_block = get_or_create_genesis_block(db)

        print(
            f"Created genesis block: "
            f"index={genesis_block.block_index}, "
            f"hash={genesis_block.block_hash}"
        )

        # Get all existing attacks in chronological ID order.
        attacks = (
            db.query(Attack)
            .order_by(Attack.id.asc())
            .all()
        )

        # Recreate blockchain blocks for existing attacks.
        for attack in attacks:
            block = create_block(
                db=db,
                attack_id=attack.id
            )

            # Update the attack with its new blockchain hash.
            attack.block_hash = block.block_hash

            print(
                f"Created block {block.block_index} "
                f"for attack {attack.id}: "
                f"{block.block_hash}"
            )

        db.commit()

        # Final integrity verification.
        is_valid = verify_chain(db)

        print("\nBlockchain rebuild complete.")
        print(f"Total attacks processed: {len(attacks)}")
        print(f"Blockchain valid: {is_valid}")

    except Exception as error:
        db.rollback()
        print(f"Error rebuilding blockchain: {error}")

    finally:
        db.close()


if __name__ == "__main__":
    rebuild_blockchain()