# Fixtura: Solana si PyNaCl in Python (0.5.0).
from nacl.public import Box, PrivateKey
from nacl.secret import SecretBox
from nacl.signing import SigningKey
from solders.keypair import Keypair


def exemple(octeti, simetrica, cheie_publica, tx):
    k = Keypair.from_bytes(octeti)  # EXPECT: Ed25519 | quantum-vulnerable
    tx.partial_sign([k])  # EXPECT: Ed25519 | quantum-vulnerable
    s = SigningKey.generate()  # EXPECT: Ed25519 | quantum-vulnerable
    b = Box(PrivateKey.generate(), cheie_publica)  # EXPECT: X25519 | quantum-vulnerable ; X25519 | quantum-vulnerable
    c = SecretBox(simetrica)  # EXPECT: XSalsa20-Poly1305 | quantum-safe
    return [s, b, c]
