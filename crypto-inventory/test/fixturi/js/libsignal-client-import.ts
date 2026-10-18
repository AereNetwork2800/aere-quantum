// Fixtura: importul pachetului fara niciun apel recunoscut e dovada slaba (unknown), o singura data pe fisier.
import { SessionCipher, ProtocolAddress } from '@signalapp/libsignal-client'; // EXPECT: @signalapp/libsignal-client | unknown

export function adresa(nume: string) {
  return { cipher: SessionCipher, address: ProtocolAddress.new(nume, 1) };
}
