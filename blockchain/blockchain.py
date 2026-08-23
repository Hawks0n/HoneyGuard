import hashlib
import json
from datetime import datetime, timezone


class Blockchain:
    def __init__(self):
        self.chain = []
        self.create_genesis_block()

    def calculate_hash(self, block: dict) -> str:
        """
        Create a deterministic SHA-256 hash for a block.
        """

        block_data = block.copy()
        block_data.pop("hash", None)

        block_string = json.dumps(
            block_data,
            sort_keys=True,
            separators=(",", ":")
        )

        return hashlib.sha256(
            block_string.encode("utf-8")
        ).hexdigest()

    def create_genesis_block(self):
        """
        Create the first block in the chain.
        """

        genesis_block = {
            "index": 0,
            "attack_id": 0,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "previous_hash": "0"
        }

        genesis_block["hash"] = self.calculate_hash(
            genesis_block
        )

        self.chain.append(genesis_block)

    def get_latest_block(self) -> dict:
        """
        Return the most recent block.
        """

        return self.chain[-1]

    def add_block(self, attack_id: int) -> dict:
        """
        Create and add a new block for an attack.
        """

        previous_block = self.get_latest_block()

        new_block = {
            "index": len(self.chain),
            "attack_id": attack_id,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "previous_hash": previous_block["hash"]
        }

        new_block["hash"] = self.calculate_hash(
            new_block
        )

        self.chain.append(new_block)

        return new_block

    def is_chain_valid(self) -> bool:
        """
        Validate hashes and links between blocks.
        """

        for index in range(1, len(self.chain)):
            current_block = self.chain[index]
            previous_block = self.chain[index - 1]

            if current_block["previous_hash"] != previous_block["hash"]:
                return False

            calculated_hash = self.calculate_hash(
                current_block
            )

            if current_block["hash"] != calculated_hash:
                return False

        return True