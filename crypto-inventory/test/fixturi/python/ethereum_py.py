# Fixtura: conturi Ethereum in Python (0.5.0).
from eth_account import Account
from eth_account.messages import encode_defunct
from web3 import Web3


def semneaza(w3, cheie, tx, mesaj, semnatura):
    cont = Account.from_key(cheie)  # EXPECT: ECDSA-secp256k1 | quantum-vulnerable
    s1 = cont.unsafe_sign_hash(Web3.keccak(text=mesaj))  # EXPECT: ECDSA-secp256k1 | quantum-vulnerable
    s2 = w3.eth.account.sign_transaction(tx, cheie)  # EXPECT: ECDSA-secp256k1 | quantum-vulnerable
    cine = Account.recover_message(encode_defunct(text=mesaj), signature=semnatura)  # EXPECT: ECDSA-secp256k1 | quantum-vulnerable
    return [s1, s2, cine]
