# Fixtura: numai importul; fisierul nu semneaza nimic (0.5.0).
from web3 import Web3  # EXPECT: ECDSA-secp256k1 | quantum-vulnerable


def adresa(x):
    return Web3.to_checksum_address(x)
