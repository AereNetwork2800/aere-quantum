// Fixtura: un fisier care importa libsignal fara niciun apel recunoscut: importul e dovada slaba (unknown), o singura data.
// Si un fisier FARA importul libsignal nu primeste nimic pentru aceleasi nume scurte (vezi negative/FaraLibsignal.java).
package fixturi;

import org.signal.libsignal.protocol.SessionCipher; // EXPECT: libsignal (org.signal.libsignal) | unknown
import org.signal.libsignal.protocol.SignalProtocolAddress;

public class LibsignalImport {
    public Object cifru(Object store, SignalProtocolAddress adresa) {
        return new SessionCipher(store, adresa);
    }
}
