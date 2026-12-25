// Fixtura: numai importul; fisierul nu semneaza nimic (0.5.0).
import { PublicKey } from '@solana/web3.js'; // EXPECT: Ed25519 | quantum-vulnerable

export const program = (adresa: string) => new PublicKey(adresa);
