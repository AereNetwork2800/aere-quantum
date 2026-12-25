// Fixtura: conturi Solana in TypeScript (0.5.0).
import { Connection, Keypair, Transaction, sendAndConfirmTransaction } from '@solana/web3.js';

export async function trimite(con: Connection, octeti: Uint8Array, tx: Transaction) {
  const k = Keypair.fromSecretKey(octeti); // EXPECT: Ed25519 | quantum-vulnerable
  const alt = Keypair.generate(); // EXPECT: Ed25519 | quantum-vulnerable
  tx.partialSign(alt); // EXPECT: Ed25519 | quantum-vulnerable
  return sendAndConfirmTransaction(con, tx, [k]); // EXPECT: Ed25519 | quantum-vulnerable
}
