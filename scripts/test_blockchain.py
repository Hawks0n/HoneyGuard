from blockchain.blockchain import Blockchain


# Create blockchain
blockchain = Blockchain()

# Add test attack blocks
block_1 = blockchain.add_block(attack_id=1)
block_2 = blockchain.add_block(attack_id=2)

print("Blockchain created!\n")

print("Genesis Block:")
print(blockchain.chain[0])

print("\nBlock 1:")
print(block_1)

print("\nBlock 2:")
print(block_2)

print("\nChain valid before tampering:")
print(blockchain.is_chain_valid())


# Tamper with an old block
blockchain.chain[1]["attack_id"] = 9999

print("\nTampering with Block 1...")
print("Chain valid after tampering:")
print(blockchain.is_chain_valid())