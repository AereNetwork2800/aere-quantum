// Bibliotecile criptografice DECLARATE in manifeste. Declararea nu e folosire: aceste intrari
// ies ca componente "library", nu ca gasiri clasificate.
import { inceputuriDeRand, randul } from './lexer.mjs';

// nume -> ce ofera (text scurt, in engleza, pentru utilizator)
const NPM = {
  'node-forge': 'RSA, AES, DES, MD5, SHA-1, SHA-2, X.509 (classical)',
  elliptic: 'ECDSA/ECDH/EdDSA on classical curves including secp256k1',
  secp256k1: 'secp256k1 ECDSA', 'tiny-secp256k1': 'secp256k1 ECDSA', '@noble/secp256k1': 'secp256k1 ECDSA',
  ethers: 'secp256k1 ECDSA accounts and signatures', web3: 'secp256k1 ECDSA accounts and signatures', viem: 'secp256k1 ECDSA accounts and signatures',
  'ethereum-cryptography': 'secp256k1, keccak, AES, scrypt',
  jsonwebtoken: 'JWS HS*/RS*/PS*/ES*', jose: 'JWS/JWE (classical algorithms)', 'jwt-simple': 'JWS HS*/RS*',
  '@noble/curves': 'secp256k1, P-256/384/521, Ed25519/X25519, Ed448, BLS12-381 (classical)',
  '@noble/post-quantum': 'ML-KEM, ML-DSA, SLH-DSA (post-quantum)',
  '@noble/hashes': 'SHA-2, SHA-3, BLAKE, legacy MD5/SHA-1/RIPEMD-160',
  '@noble/ed25519': 'Ed25519',
  'crypto-js': 'AES, DES, 3DES, RC4, MD5, SHA-1, SHA-2', tweetnacl: 'Ed25519, X25519, XSalsa20-Poly1305',
  'libsodium-wrappers': 'Ed25519, X25519, XChaCha20-Poly1305, Argon2', 'node-rsa': 'RSA', jsrsasign: 'RSA, ECDSA, X.509',
  openpgp: 'OpenPGP: RSA, ECC, AES', bcrypt: 'bcrypt password hashing', bcryptjs: 'bcrypt password hashing', argon2: 'Argon2 password hashing',
  sshpk: 'SSH keys: RSA, ECDSA, Ed25519', '@peculiar/x509': 'X.509 certificates', pkijs: 'X.509/CMS',
};
const PYPI = {
  cryptography: 'RSA, EC, DH, Ed25519/X25519, AES, hashes (pyca/cryptography)',
  pycryptodome: 'RSA, DSA, ECC, AES, DES, hashes', pycryptodomex: 'RSA, DSA, ECC, AES, DES, hashes',
  pycrypto: 'RSA, DSA, AES, DES (unmaintained since 2013)', ecdsa: 'ECDSA on classical curves', pyjwt: 'JWS HS*/RS*/ES*/PS*/EdDSA',
  'python-jose': 'JWS/JWE (classical algorithms)', jwcrypto: 'JWS/JWE (classical algorithms)', pynacl: 'Ed25519, X25519',
  pyopenssl: 'TLS and X.509 via OpenSSL', paramiko: 'SSH: RSA, ECDSA, Ed25519, classical key exchange', 'liboqs-python': 'post-quantum KEMs and signatures (liboqs)',
  oqs: 'post-quantum KEMs and signatures (liboqs)', web3: 'secp256k1 ECDSA accounts', 'eth-account': 'secp256k1 ECDSA accounts', 'eth-keys': 'secp256k1 ECDSA',
  coincurve: 'secp256k1 ECDSA', bcrypt: 'bcrypt password hashing', 'argon2-cffi': 'Argon2 password hashing', passlib: 'password hashing', rsa: 'RSA (pure Python)',
};
const MAVEN_GROUP = {
  'org.bouncycastle': 'Bouncy Castle: classical and post-quantum algorithms',
  'io.jsonwebtoken': 'JJWT: JWS HS*/RS*/ES*/PS*/EdDSA', 'com.nimbusds': 'Nimbus JOSE+JWT', 'com.auth0': 'java-jwt (if artifact is java-jwt)',
  'org.web3j': 'secp256k1 ECDSA accounts (web3j)', 'com.google.crypto.tink': 'Tink: AEAD, signatures, hybrid encryption', 'org.conscrypt': 'Conscrypt TLS provider',
  // 0.4.0 (2026-10-18, libsignal pentru Android/JVM si bibliotecile obisnuite ale unei aplicatii Android)
  'org.signal': 'libsignal: Curve25519 identity and prekeys (X3DH/PQXDH), Kyber prekeys, Double Ratchet, SPQR, sealed sender',
  'org.whispersystems': 'legacy Signal protocol libraries (Curve25519, Double Ratchet)',
  'org.mindrot': 'bcrypt password hashing (jbcrypt)', 'de.mkammerer': 'Argon2 password hashing (argon2-jvm)', 'com.lambdaworks': 'scrypt',
  'org.bitcoinj': 'secp256k1 ECDSA (bitcoinj)',
};
// Swift Package Manager (Package.swift) si CocoaPods (Podfile, *.podspec), 0.4.0: pachetele criptografice cunoscute, dupa calea depozitului
// sau numele pachetului / pod-ului. Versiunea e CERINTA declarata (from:, exact:, '~> 1.8'), nu cea rezolvata din Package.resolved / Podfile.lock.
const SWIFT_PKG = [
  [/(^|\/)apple\/swift-crypto$|^swift-crypto$|^Crypto$/i, 'swift-crypto: the CryptoKit API on every platform (AES-GCM, ChaChaPoly, SHA-2, HMAC, HKDF, P-256/384/521, Curve25519; RSA in _CryptoExtras)'],
  [/(^|\/)krzyzanowskim\/CryptoSwift$|^CryptoSwift$/i, 'CryptoSwift: AES, ChaCha20, Blowfish, RSA, SHA-2/3, MD5, SHA-1, HMAC, PBKDF2 (pure Swift)'],
  [/(^|\/)jedisct1\/swift-sodium$|^swift-sodium$|^Sodium$/i, 'swift-sodium (libsodium): X25519, Ed25519, XSalsa20/XChaCha20-Poly1305, Argon2, BLAKE2b'],
  [/(^|\/)signalapp\/libsignal(-client)?$|^LibSignalClient$/i, 'libsignal: Curve25519 identity and prekeys (X3DH/PQXDH), Kyber prekeys, Double Ratchet, SPQR, sealed sender'],
  [/(^|\/)apple\/swift-certificates$|^swift-certificates$|^X509$/i, 'X.509 certificates (swift-certificates)'],
  [/(^|\/)apple\/swift-nio-ssl$|^swift-nio-ssl$/i, 'TLS for SwiftNIO (BoringSSL)'],
  [/(^|\/)(GigaBitcoin\/secp256k1\.swift|21-DOT-DEV\/swift-secp256k1)$|^secp256k1(\.swift)?$/i, 'secp256k1 ECDSA/Schnorr'],
  [/(^|\/)(skywinder|web3swift-team)\/web3swift$|^web3swift$/i, 'secp256k1 ECDSA accounts and signatures (web3swift)'],
  [/(^|\/)airsidemobile\/JOSESwift$|^JOSESwift$/i, 'JWS/JWE (classical algorithms)'],
  [/(^|\/)TakeScoop\/SwiftyRSA$|^SwiftyRSA$/i, 'RSA'],
  [/(^|\/)datatheorem\/TrustKit$|^TrustKit$/i, 'certificate pinning (SPKI)'],
  [/(^|\/)krzyzanowskim\/OpenSSL$|^OpenSSL(-Universal)?$/i, 'OpenSSL'],
  [/(^|\/)tmthecoder\/Argon2Swift$|^Argon2Swift$/i, 'Argon2 password hashing'],
];
const swiftPachet = (cale, nume) => SWIFT_PKG.find(([re]) => (cale && re.test(cale)) || (nume && re.test(nume)));
const GO = [
  [/^golang\.org\/x\/crypto$/, 'extended crypto: ssh, chacha20poly1305, curve25519, bcrypt, argon2'],
  [/^github\.com\/cloudflare\/circl$/, 'CIRCL: ML-KEM, ML-DSA, SLH-DSA, hybrid KEMs, classical curves'],
  [/^github\.com\/ethereum\/go-ethereum$/, 'secp256k1 ECDSA accounts and signatures'],
  [/^github\.com\/golang-jwt\/jwt(\/v\d+)?$/, 'JWS HS*/RS*/ES*/PS*/EdDSA'],
  [/^github\.com\/decred\/dcrd\/dcrec\/secp256k1(\/v\d+)?$/, 'secp256k1 ECDSA'],
  [/^github\.com\/btcsuite\/btcd\/btcec(\/v\d+)?$/, 'secp256k1 ECDSA'],
  [/^filippo\.io\/edwards25519$/, 'Edwards25519 group arithmetic'],
  [/^github\.com\/open-quantum-safe\/liboqs-go$/, 'post-quantum KEMs and signatures (liboqs)'],
];
// Cargo (0.3.0): crate-urile criptografice cunoscute de detectorul Rust, cu numele lor din registru (liniuta, nu liniuta jos), plus
// cele care se vad numai in manifest (furnizori, legaturi). Versiunea citita e CERINTA declarata ("0.10", "^1.2"), nu versiunea
// rezolvata din Cargo.lock; purl-ul o poarta numai cand e un numar simplu.
import { CRATE_RUST } from './detect-rust.mjs';
const CARGO = [
  ...Object.entries(CRATE_RUST).map(([c, v]) => [new RegExp('^' + c.replace(/_/g, '-') + '$'), v.ofera]),
  [/^md-5$/, 'MD5'],
  [/^cfb-mode$/, 'the CFB mode'],
  [/^aws-lc-rs$/, 'AWS-LC: AES-GCM, ChaCha20-Poly1305, SHA-2, HMAC, HKDF, Ed25519, ECDSA, RSA, X25519, ML-KEM, ML-DSA'],
  [/^rustls-(webpki|pki-types|native-certs|platform-verifier)$/, 'certificate handling for rustls'],
  [/^webpki(-roots)?$/, 'WebPKI certificate validation (roots or verifier)'],
  [/^openssl-sys$/, 'OpenSSL bindings'],
  [/^pqcrypto$/, 'PQClean post-quantum KEMs and signatures (meta-crate)'],
  [/^(x509-parser|x509-cert|rcgen)$/, 'X.509 certificates'],
  [/^(ed25519|ecdsa|elliptic-curve|signature|aead|cipher|digest|kem)$/, 'RustCrypto trait crate (algorithm chosen by the implementation crate)'],
  [/^(sodiumoxide|libsodium-sys|dryoc)$/, 'libsodium (NaCl): X25519, Ed25519, XSalsa20/XChaCha20-Poly1305, Argon2'],
];

export const NUME_MANIFEST = /^(package\.json|requirements[\w.-]*\.txt|pyproject\.toml|pom\.xml|build\.gradle(\.kts)?|libs\.versions\.toml|go\.mod|Cargo\.toml|Package\.swift|Podfile|[\w.+-]+\.podspec)$/;

function lib(ecosistem, nume, versiune, ofera, pos, inceputuri, fisier) {
  const { line } = randul(inceputuri, pos);
  const v = versiune && /^[\w.-]+$/.test(versiune) ? '@' + versiune : '';
  const purl = ecosistem === 'npm' ? `pkg:npm/${nume.startsWith('@') ? '%40' + nume.slice(1) : nume}${v}`
    : ecosistem === 'pypi' ? `pkg:pypi/${nume}${v}`
      : ecosistem === 'maven' ? `pkg:maven/${nume.replace(':', '/')}${v}`
        : ecosistem === 'cargo' ? `pkg:cargo/${nume}${v}`
          : ecosistem === 'swift' ? `pkg:swift/${nume}${v}`
            : ecosistem === 'cocoapods' ? `pkg:cocoapods/${nume}${v}`
              : `pkg:golang/${nume}${versiune ? '@' + versiune : ''}`;
  return { file: fisier, line, ecosystem: ecosistem, name: nume, version: versiune || undefined, provides: ofera, purl };
}

// versiunea dintr-o cerinta CocoaPods ('~> 1.8', '>= 2.0', '1.8.0')
const versiunePod = (s) => (s ? s.replace(/^[~>=<\s]+/, '').trim() || undefined : undefined);

export function citesteManifest(text, numeFisier, rel) {
  const inceputuri = inceputuriDeRand(text);
  const r = [];
  if (numeFisier === 'package.json') {
    let j;
    try { j = JSON.parse(text); } catch { return { biblioteci: [], eroare: 'package.json is not valid JSON' }; }
    for (const sect of ['dependencies', 'devDependencies', 'peerDependencies', 'optionalDependencies']) {
      const d = j && j[sect];
      if (!d || typeof d !== 'object') continue;
      const ps = text.indexOf(`"${sect}"`);
      for (const [nume, ver] of Object.entries(d)) {
        const ofera = NPM[nume] || (/^@ethersproject\//.test(nume) ? 'secp256k1 ECDSA (ethers v5 module)' : null);
        if (!ofera) continue;
        const pos = text.indexOf(`"${nume}"`, ps < 0 ? 0 : ps);
        r.push(lib('npm', nume, String(ver).replace(/^[\^~>=<\s]+/, ''), ofera, pos < 0 ? 0 : pos, inceputuri, rel));
      }
    }
  } else if (/^requirements/.test(numeFisier)) {
    let pos = 0;
    for (const linie of text.split('\n')) {
      const t = linie.replace(/#.*/, '').trim();
      const m = /^([A-Za-z0-9_.-]+)(?:\[[^\]]*\])?\s*(?:[=<>!~]=?\s*([\w.*+-]+))?/.exec(t);
      if (m) {
        const nume = m[1].toLowerCase().replace(/_/g, '-');
        if (PYPI[nume]) r.push(lib('pypi', nume, m[2], PYPI[nume], pos + linie.indexOf(m[1]), inceputuri, rel));
      }
      pos += linie.length + 1;
    }
  } else if (numeFisier === 'pyproject.toml') {
    let pos = 0;
    let sectiune = '';
    for (const linie of text.split('\n')) {
      const h = /^\s*\[([^\]]+)\]/.exec(linie);
      if (h) sectiune = h[1];
      for (const m of linie.matchAll(/["']([A-Za-z0-9_.-]+)(?:\[[^\]]*\])?\s*(?:[=<>!~]=?\s*([\w.*+-]+))?[^"']*["']/g)) {
        const nume = m[1].toLowerCase().replace(/_/g, '-');
        if (PYPI[nume]) r.push(lib('pypi', nume, m[2], PYPI[nume], pos + m.index + 1, inceputuri, rel));
      }
      const p = /^\s*([A-Za-z0-9_.-]+)\s*=\s*(?:["']([^"']*)["']|\{)/.exec(linie);
      if (p && /dependencies/.test(sectiune)) {
        const nume = p[1].toLowerCase().replace(/_/g, '-');
        if (PYPI[nume]) r.push(lib('pypi', nume, p[2] ? p[2].replace(/^[\^~>=<\s]+/, '') : undefined, PYPI[nume], pos + linie.indexOf(p[1]), inceputuri, rel));
      }
      pos += linie.length + 1;
    }
  } else if (numeFisier === 'pom.xml') {
    for (const m of text.matchAll(/<dependency>([\s\S]*?)<\/dependency>/g)) {
      const g = /<groupId>\s*([^<\s]+)\s*<\/groupId>/.exec(m[1]);
      const a = /<artifactId>\s*([^<\s]+)\s*<\/artifactId>/.exec(m[1]);
      const v = /<version>\s*([^<\s]+)\s*<\/version>/.exec(m[1]);
      if (!g || !a) continue;
      const ofera = MAVEN_GROUP[g[1]];
      if (!ofera) continue;
      r.push(lib('maven', `${g[1]}:${a[1]}`, v && !/\$\{/.test(v[1]) ? v[1] : undefined, ofera, m.index + m[0].indexOf(a[0]), inceputuri, rel));
    }
  } else if (/^build\.gradle/.test(numeFisier) || numeFisier === 'libs.versions.toml') {
    // Groovy si Kotlin DSL ("group:artifact:version"), si catalogul de versiuni Gradle (module = "group:artifact", versiunea in alt camp)
    for (const m of text.matchAll(/["']([\w.-]+):([\w.-]+)(?::([\w.-]+))?["']/g)) {
      const ofera = MAVEN_GROUP[m[1]];
      if (ofera) r.push(lib('maven', `${m[1]}:${m[2]}`, m[3], ofera, m.index + 1, inceputuri, rel));
    }
  } else if (numeFisier === 'Package.swift') {
    // .package(url: "https://github.com/apple/swift-crypto.git", from: "3.0.0"), .package(url: ..., exact: / .upToNextMajor(from: / "1.0.0"..<),
    // .package(name: "LibSignalClient", path: "../..")
    for (const m of text.matchAll(/\.package\s*\(([^()]*(?:\([^()]*\)[^()]*)*)\)/g)) {
      const a = m[1];
      const url = /\burl\s*:\s*"([^"]+)"/.exec(a);
      const nume = /\bname\s*:\s*"([^"]+)"/.exec(a);
      const cale = url ? url[1].replace(/^[a-z]+:\/\//i, '').replace(/^git@([^:]+):/, '$1/').replace(/\.git$/, '').replace(/\/+$/, '') : null;
      const intrare = swiftPachet(cale, nume ? nume[1] : (cale ? cale.split('/').pop() : null));
      if (!intrare) continue;
      const v = /\b(?:from|exact)\s*:\s*"([^"]+)"/.exec(a) || /\.upToNext(?:Major|Minor)\s*\(\s*from\s*:\s*"([^"]+)"/.exec(a) || /"([^"]+)"\s*\.\.[.<]/.exec(a);
      r.push(lib('swift', cale || nume[1], v ? v[1] : undefined, intrare[1], m.index + m[0].indexOf(url ? url[0] : nume[0]), inceputuri, rel));
    }
  } else if (numeFisier === 'Podfile' || /\.podspec$/.test(numeFisier)) {
    // pod 'CryptoSwift', '~> 1.8'   /   s.dependency 'CryptoSwift', '~> 1.8'
    for (const m of text.matchAll(/(?:^|\s)(?:pod|\w+\.dependency)\s+['"]([^'"]+)['"](?:\s*,\s*['"]([^'"]+)['"])?/g)) {
      const intrare = swiftPachet(null, m[1].split('/')[0]);
      if (intrare) r.push(lib('cocoapods', m[1].split('/')[0], versiunePod(m[2]), intrare[1], m.index + m[0].indexOf(m[1]), inceputuri, rel));
    }
  } else if (numeFisier === 'go.mod') {
    let pos = 0;
    let inRequire = false;
    for (const linie of text.split('\n')) {
      const t = linie.replace(/\/\/.*/, '').trim();
      if (/^require\s*\($/.test(t)) inRequire = true;
      else if (inRequire && t === ')') inRequire = false;
      const m = inRequire ? /^([\w.\-/]+)\s+(v[\w.\-+]+)/.exec(t) : /^require\s+([\w.\-/]+)\s+(v[\w.\-+]+)/.exec(t);
      if (m) {
        const intrare = GO.find(([re]) => re.test(m[1]));
        if (intrare) r.push(lib('golang', m[1], m[2], intrare[1], pos + linie.indexOf(m[1]), inceputuri, rel));
      }
      pos += linie.length + 1;
    }
  } else if (numeFisier === 'Cargo.toml') {
    // sectiunile [dependencies], [dev-dependencies], [build-dependencies], [workspace.dependencies], [target.'cfg(...)'.dependencies]
    // si forma tabel [dependencies.nume] cu `version =` / `package =` pe randurile urmatoare
    let pos = 0;
    let inDependente = false;
    let tabel = null; // { nume, pos, versiune, pachet } pentru [dependencies.nume]
    const inchide = () => {
      if (!tabel) return;
      const nume = tabel.pachet || tabel.nume;
      const intrare = CARGO.find(([re]) => re.test(nume));
      if (intrare) r.push(lib('cargo', nume, tabel.versiune, intrare[1], tabel.pos, inceputuri, rel));
      tabel = null;
    };
    const valoare = (s) => { const v = /^\s*["']([^"']*)["']/.exec(s); return v ? v[1].trim() : undefined; };
    for (const linie of text.split('\n')) {
      const t = linie.replace(/\s+#.*$/, '').replace(/^#.*$/, '').trim();
      let h;
      if ((h = /^\[\s*(.+?)\s*\]$/.exec(t))) {
        inchide();
        const s = h[1].replace(/\s+/g, '');
        const dep = /^(?:workspace\.|target\.(?:'[^']*'|"[^"]*"|[^.]+)\.)?(dependencies|dev-dependencies|build-dependencies)(?:\.(?:"([^"]+)"|([\w.-]+)))?$/.exec(s);
        inDependente = !!dep;
        const numeTabel = dep && (dep[2] || dep[3]);
        if (numeTabel) tabel = { nume: numeTabel, pos: pos + linie.indexOf(numeTabel), versiune: undefined, pachet: null };
      } else if (tabel) {
        let m;
        if ((m = /^version\s*=\s*(.+)$/.exec(t))) tabel.versiune = valoare(m[1]);
        else if ((m = /^package\s*=\s*(.+)$/.exec(t))) tabel.pachet = valoare(m[1]);
      } else if (inDependente && t) {
        const m = /^(?:"([^"]+)"|([\w.-]+))\s*=\s*(.+)$/.exec(t);
        if (m) {
          let nume = m[1] || m[2];
          let versiune;
          const val = m[3].trim();
          if (val.startsWith('{')) {
            const v = /\bversion\s*=\s*["']([^"']*)["']/.exec(val);
            const pk = /\bpackage\s*=\s*["']([^"']*)["']/.exec(val);
            if (pk) nume = pk[1];
            versiune = v ? v[1].trim() : undefined;
          } else {
            versiune = valoare(val);
          }
          const intrare = CARGO.find(([re]) => re.test(nume));
          if (intrare) r.push(lib('cargo', nume, versiune, intrare[1], pos + linie.indexOf(m[1] || m[2]), inceputuri, rel));
        }
      }
      pos += linie.length + 1;
    }
    inchide();
  }
  return { biblioteci: r };
}
