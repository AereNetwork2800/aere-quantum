// Clase locale cu aceleasi nume ca ale bibliotecilor Solana: nicio gasire (0.5.0).
import { Keypair, sendAndConfirmTransaction } from './joc/perechi';

export function joaca(tx: { partialSign(x: unknown): void }) {
  const k = Keypair.generate();
  tx.partialSign(k);
  return sendAndConfirmTransaction(tx, [k]);
}
