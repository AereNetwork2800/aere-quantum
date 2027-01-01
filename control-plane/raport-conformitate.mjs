// raport-conformitate.mjs - AERE Quantum (roadmap master, punctul 16): RAPORTUL DE CONFORMITATE post-cuantica al unei organizatii,
// construit peste planul de migrare (plan-migrare.mjs, care citeste inventarul crypto-inventory si scanarea readiness-service) si
// legat de un plic AERE Proof Protocol (AIP-23) de fel `compliance`, ca oricine sa poata verifica ce raport a fost emis.
//
// CE SPUNE: pentru fiecare actiune din plan, ce regimuri i se aplica, termenul fiecaruia si cate zile mai sunt la data raportului.
// CE NU SPUNE: raportul NU e o certificare si NU e o opinie juridica; termenele sunt ale documentelor numite, citite la data scrisa
// langa fiecare regim, iar una din surse (CNSA 2.0) e citita dintr-o sursa secundara, spus ca atare (sursa primara NSA refuza
// descarcarea automata, 403, masurat 2026-09-28).
//
// REGIMURILE (fiecare cu sursa si data citirii):
//  - NIST, Cryptographic Algorithm Transitions (30 decembrie 2026; citit pe 2026-12-31 pe csrc.nist.gov, pagina si tabelul pe algoritmi): inlocuieste
//    SP 800-131A si IR 8547 (ale carui date, 2030 / 2035, erau citate aici pana azi, D-828). Termenul atarna acum de PARAMETRI: curbele sub 384 biti
//    (P-256, Ed25519, X25519, secp256k1 prin taria ei) depreciate ACUM si interzise dupa 2027; RSA >= 2048 si curbele de 384+ depreciate dupa 2028;
//    toate, planificate interzise dupa 2032. Deja interzise: DSA, DH pe corp finit cu parametri FIPS 186, RSA < 2048, curbele < 224.
//    Parametrii care nu se vad primesc termenul cel mai apropiat (2027) si raportul SPUNE ca nu se vad.
//  - Foaia de parcurs coordonata a UE (2025-06-23): inventar si planuri pana la 31.12.2026; pentru cazurile cu RISC INALT, tranzitia
//    pana la 31.12.2030 ("quantum-vulnerable public key mechanisms shall not be used stand-alone after the end of 2030"); risc mediu
//    pana la 31.12.2035. Un mecanism HIBRID (clasic + PQ) nu e "stand-alone", deci e conform la 2030.
//  - CNSA 2.0 (NSA, pentru sistemele de securitate nationala; profil OPTIONAL): servere web si servicii cloud: suport si preferinta
//    din 2025, exclusiv din 2033; semnarea software/firmware: 2025 / 2030; echipamente de retea: 2026 / 2030; sisteme de operare:
//    2027 / 2033. Categoria unui activ nu se vede din inventar: se da explicit (`cnsaCategories`), altfel se presupune "web-cloud"
//    pentru ce vine din scanarea TLS si se SCRIE ca presupunere.
//  - MAS (Singapore), circulara PROPUSA pentru institutiile financiare (consultarea P019-2026, 6 nov 2026, inchisa pe 23 nov; citita in PDF-ul
//    MAS pe 2027-01-01; profil OPTIONAL, `mas`): plan pana la 31.12.2027, sistemele critice pana la 31.12.2030, restul pana la 31.12.2034;
//    CIIO, DSIB si NETS depun planul la MAS pana la 30.06.2027, iar CIIO termina sistemele CII pana la 31.12.2029. Nu obliga juridic, si e un proiect: raportul o spune.
// Raportul e in ENGLEZA (forma 2, 2026-09-29): il citesc clientul si auditorul lui.
//
//   import { raportConformitate, verificaRaport } from './raport-conformitate.mjs'
//   const r = raportConformitate({ plan, organization, risk: 'high'|'medium', date: '2026-09-28', cnsa: false|true, cnsaCategories, mas: 'fi'|'dsib'|'ciio' })
//   -> { report, envelope, evidenceHash }  (envelope = AIP-23 compliance, evidenceHash = sha256 al raportului canonic)
import crypto from 'node:crypto';
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';

// constructorul de plicuri: langa planul de control intr-o copie publica (../proof-kinds), sau in depozitul de dezvoltare (tools/)
const PK = [new URL('../proof-kinds/proof-kinds.mjs', import.meta.url), new URL('../../tools/proof-kinds/proof-kinds.mjs', import.meta.url)].find((u) => fs.existsSync(fileURLToPath(u)));
if (!PK) throw new Error('raport-conformitate: the proof-kinds builder is not beside the control plane (../proof-kinds) nor in tools/');
const { buildProof } = await import(PK.href);

export const VERSIUNE = 'aere-quantum/compliance-report/4 (2027-01-01)';
// profilurile MAS: ce fel de institutie e (ea stie; nu se ghiceste)
export const PROFILURI_MAS = Object.freeze({
  fi: Object.freeze({ name: 'financial institution', plan: '2027-12-31', planTo: 'developed', critical: '2030-12-31' }),
  dsib: Object.freeze({ name: 'domestic systemically important bank, or NETS', plan: '2027-06-30', planTo: 'submitted to MAS', critical: '2030-12-31' }),
  ciio: Object.freeze({ name: 'critical information infrastructure owner', plan: '2027-06-30', planTo: 'submitted to MAS', critical: '2029-12-31' }),
});
export const REGIMURI = Object.freeze({
  'nist-transitions': Object.freeze({
    name: 'NIST, Cryptographic Algorithm Transitions',
    source: 'https://csrc.nist.gov/projects/crypto-transitions', sourceDate: '2026-12-30', read: '2026-12-31', verified: 'primary',
    status: 'in force; it supersedes the transition guidelines in SP 800-131A and NIST IR 8547',
    deadlines: Object.freeze({
      'curve-below-384': Object.freeze({ deprecated: '2026-12-30', disallowed: '2027-12-31' }),
      'rsa-or-curve-384': Object.freeze({ deprecated: '2028-12-31', disallowed: '2032-12-31' }),
      'already-disallowed': Object.freeze({ deprecated: null, disallowed: '2026-12-30' }),
    }),
    note: 'after a date of disallowance, signatures made before it may still be verified and keys recomputed (legacy use), and a classical algorithm may remain one component of an approved hybrid',
  }),
  'eu-2025': Object.freeze({
    name: 'A Coordinated Implementation Roadmap for the Transition to Post-Quantum Cryptography (EU)',
    source: 'https://digital-strategy.ec.europa.eu/en/library/coordinated-implementation-roadmap-transition-post-quantum-cryptography',
    sourceDate: '2025-06-23', read: '2026-09-28', verified: 'primary (the date) and secondary (the text of the deadlines)',
    deadlines: Object.freeze({ inventory: '2026-12-31', highRisk: '2030-12-31', mediumRisk: '2035-12-31' }),
  }),
  'mas-proposed': Object.freeze({
    name: 'Proposed Circular on Financial Sector Quantum-Safe Migration Guidance and Timelines (Monetary Authority of Singapore, consultation P019-2026)',
    source: 'https://www.mas.gov.sg/publications/consultations/2026/consultation-paper-on-quantum-safe-migration-guidance-and-timelines-for-the-financial-sector',
    sourceDate: '2026-11-06', read: '2027-01-01', verified: 'primary',
    status: 'proposed: the consultation closed on November 23, 2026 and no final circular was found on the date read; supervisory expectations, not legally binding obligations',
    deadlines: Object.freeze({ plan: '2027-12-31', criticalSystems: '2030-12-31', remainingSystems: '2034-12-31', planSubmittedByCiioDsibNets: '2027-06-30', ciiSystems: '2029-12-31' }),
  }),
  'cnsa-2.0': Object.freeze({
    name: 'CNSA 2.0 (NSA), national security systems',
    source: 'https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF', sourceDate: '2022-09-07', read: '2026-09-28',
    verified: 'secondary: the primary source refuses automated download (403); the same table in two secondary sources',
    categories: Object.freeze({
      'web-cloud': Object.freeze({ name: 'web servers and cloud services', prefer: '2025-12-31', exclusive: '2033-12-31' }),
      'software-signing': Object.freeze({ name: 'software and firmware signing', prefer: '2025-12-31', exclusive: '2030-12-31' }),
      'networking': Object.freeze({ name: 'networking equipment (VPNs, routers)', prefer: '2026-12-31', exclusive: '2030-12-31' }),
      'operating-systems': Object.freeze({ name: 'operating systems', prefer: '2027-12-31', exclusive: '2033-12-31' }),
    }),
  }),
});

// natura unei actiuni din plan: schimb de cheie (HNDL), semnatura/autentificare, sau configuratie (nu un algoritm vulnerabil).
// Pentru actiunile din inventar se citeste primitiva scrisa de planificator (campul `primitive`), nu textul problemei.
export function natura(a) {
  const ref = String(a.ref || '');
  if (ref.startsWith('tls-kex:')) return 'key-exchange';
  if (ref.startsWith('tls-cert:')) return 'signature';
  if (ref.startsWith('tls-conf:') || ref.startsWith('tls-cert-expiry:') || ref.startsWith('tls-cert-rsa:')) return 'configuration';
  if (a.source === 'inventory') {
    const p = String(a.primitive || '');
    if (p === 'key-agree' || p === 'kem' || p === 'pke') return 'key-exchange';
    if (p === 'signature') return 'signature';
    // material cu cheie publica vulnerabil a carui FOLOSIRE nu se vede din fisier (ex. o cheie privata RSA: semnatura sau cifrare);
    // prins de proba pe iesirea reala a inventarului (28 sept): prima forma il lasa "neclasificat"
    return 'key-use-unknown';
  }
  return 'unclassified';
}

// Clasa de parametri a unei actiuni, din numele algoritmului scris de inventar sau de scanare (`current`, `problem`): de ea atarna termenul NIST.
// null = nu se vede (ex. "ECDSA/RSA", o cheie RSA fara marime spusa, un certificat): raportul ia termenul cel mai apropiat si o spune.
export function clasaParametrilor(a) {
  const t = `${a.current || ''} ${a.problem || ''}`;
  const rsa = [...t.matchAll(/\bRSA(?:-(?:PSS|OAEP|PKCS1))?[- ](\d{3,5})\b/gi)].map((m) => Number(m[1]));
  const curbe = [...t.matchAll(/secp(\d{3})[rk]1|brainpoolP(\d{3})[rt]1|\bP-?(192|224|256|384|521)\b|prime(\d{3})v1|(?:X|Ed|Curve|Edwards)(25519|448)\b/gi)]
    .map((m) => Number(m[1] || m[2] || m[3] || m[4] || (m[5] === '25519' ? 255 : 448)));
  if (/(?<![A-Za-z-])DSA\b/.test(t) || /(?<![A-Za-z])DH\b/.test(t)) return 'already-disallowed';
  if (rsa.some((b) => b < 2048) || curbe.some((b) => b < 224)) return 'already-disallowed';
  if (curbe.some((b) => b < 384)) return 'curve-below-384';
  if (curbe.length || (rsa.length && !/\bEC|\bEd/.test(t))) return 'rsa-or-curve-384';
  return null;
}
function termenNist(a, date) {
  const D = REGIMURI['nist-transitions'].deadlines, c = clasaParametrilor(a);
  if (c === 'already-disallowed') return { parameters: c, deadline: D[c].disallowed, what: 'already disallowed for new use (NIST, December 30, 2026)', days: zile(date, D[c].disallowed) };
  if (c === 'rsa-or-curve-384') return { parameters: c, deadline: D[c].deprecated, what: 'RSA of 2048 bits or more, or a curve of 384 bits or more: deprecated after 2028; planned to be disallowed after 2032', days: zile(date, D[c].deprecated) };
  const d = D['curve-below-384'].disallowed;
  return c ? { parameters: c, deadline: d, what: 'a curve smaller than 384 bits: deprecated since December 30, 2026; disallowed after 2027', days: zile(date, d) }
    : { parameters: null, deadline: d, what: 'the parameters are not visible in what was measured: the nearest date (the one for curves smaller than 384 bits, end of 2027) applies until they are known', days: zile(date, d) };
}

const zile = (de, pana) => Math.floor((Date.parse(pana + 'T23:59:59Z') - Date.parse(de + 'T00:00:00Z')) / 86400e3);

/**
 * @param {{plan: object, organization: string, risk?: 'high'|'medium', date: string, cnsa?: boolean, cnsaCategories?: object, mas?: 'fi'|'dsib'|'ciio'}} p
 */
export function raportConformitate({ plan, organization, risk, date, cnsa = false, cnsaCategories = {}, mas } = {}) {
  if (!plan || !Array.isArray(plan.actions)) throw new Error('compliance report: a plan without actions (the output of the planner is needed)');
  if (!organization) throw new Error('compliance report: organization is required');
  if (!/^\d{4}-\d{2}-\d{2}$/.test(String(date || ''))) throw new Error('compliance report: date is required, YYYY-MM-DD (the report is a dated snapshot)');
  // RC2 (2026-09-29): o data de forma buna dar inexistenta (2026-13-45) dadea zile NaN in raport; se cere o zi calendaristica reala
  const zi0 = new Date(date + 'T00:00:00Z');
  if (Number.isNaN(zi0.getTime()) || zi0.toISOString().slice(0, 10) !== date) throw new Error('compliance report: date is not a real calendar day');
  if (risk !== undefined && risk !== 'high' && risk !== 'medium') throw new Error('compliance report: risk = high | medium');
  if (mas !== undefined && !(typeof mas === 'string' && Object.hasOwn(PROFILURI_MAS, mas))) throw new Error('compliance report: mas = fi | dsib | ciio');
  const M = mas ? PROFILURI_MAS[mas] : null, MT = REGIMURI['mas-proposed'].deadlines;
  const U = REGIMURI['eu-2025'], C = REGIMURI['cnsa-2.0'];
  const constatari = [];
  for (const a of plan.actions) {
    const nat = natura(a);
    const reg = [];
    if (nat === 'key-exchange' || nat === 'signature' || nat === 'key-use-unknown') {
      reg.push({ regime: 'nist-transitions', ...termenNist(a, date) });
      const tu = risk === 'medium' ? U.deadlines.mediumRisk : U.deadlines.highRisk;
      reg.push({ regime: 'eu-2025', deadline: tu, what: risk === 'medium' ? 'medium risk: transition by 2035' : risk === 'high'
        ? 'high risk: no vulnerable mechanism used stand-alone after 2030 (hybrid is compliant)' : 'risk not declared: the high-risk deadline (2030) applies until it is declared',
        days: zile(date, tu) });
      if (M) {
        const tm = risk === 'medium' ? MT.remainingSystems : M.critical;
        reg.push({ regime: 'mas-proposed', deadline: tm, what: risk === 'medium' ? 'a system that is not critical: migrated by the end of 2034 (proposed)'
          : `${mas === 'ciio' ? 'a system of the critical information infrastructure: migrated by the end of 2029' : 'a critical system: migrated by the end of 2030'} (proposed)${risk === 'high' ? '' : '; risk not declared: the date for critical systems applies until it is declared'}`,
          days: zile(date, tm) });
      }
      if (cnsa) {
        // RC3 (2026-09-29): numai chei PROPRII (Object.hasOwn); o categorie ca 'constructor' sau un ref '__proto__' luau valori mostenite din prototip
        const data_ = Object.hasOwn(cnsaCategories, a.ref) ? cnsaCategories[a.ref] : null;
        const cat = data_ || (String(a.ref).startsWith('tls-') ? 'web-cloud' : null);
        const cc = typeof cat === 'string' && Object.hasOwn(C.categories, cat) ? C.categories[cat] : null;
        if (cc) reg.push({ regime: 'cnsa-2.0', category: cat, assumed: !data_, deadline: cc.exclusive, prefer: cc.prefer,
          what: `${cc.name}: supported and preferred by ${cc.prefer.slice(0, 4)}, exclusive by ${cc.exclusive.slice(0, 4)}`, days: zile(date, cc.exclusive) });
        else reg.push({ regime: 'cnsa-2.0', category: null, deadline: null, what: 'the CNSA category of the asset is not given (cnsaCategories); the deadline cannot be set', days: null });
      }
    }
    const termene = reg.filter((r) => r.deadline).map((r) => r.deadline).sort();
    constatari.push({
      ref: a.ref, asset: a.asset, problem: a.problem, current: a.current || null, nature: nat, urgency: a.urgency, method: a.method, product: a.product || null,
      target: a.target, blocker: a.blocker || null, regimes: reg, nearestDeadline: termene[0] || null,
      // HNDL: schimbul de cheie e expus AZI (datele se recolteaza acum); semnatura nu (falsificarea vine odata cu calculatorul cuantic)
      // null = nu se stie: o cheie folosita la cifrare/transport e expusa azi, una folosita la semnatura nu
      // 2026-10-18 (libsignal): un schimb de cheie din COD DE TEST nu protejeaza nicio data, deci nu e expus azi; se numara separat
      // (pe libsignal 150 din 194 de "expuse azi" erau chei de test, si verdictul le punea in fata clientului ca recoltabile)
      exposedToday: nat === 'key-exchange' ? a.scope !== 'test' : nat === 'key-use-unknown' ? null : false,
      scope: a.scope === 'test' ? 'test' : 'production',
    });
  }
  const cuTermen = constatari.filter((c) => c.nearestDeadline);
  const rezumat = {
    actions: constatari.length,
    keyExchange: constatari.filter((c) => c.nature === 'key-exchange').length,
    signatures: constatari.filter((c) => c.nature === 'signature').length,
    unknownUse: constatari.filter((c) => c.nature === 'key-use-unknown').length,
    configuration: constatari.filter((c) => c.nature === 'configuration').length,
    unclassified: constatari.filter((c) => c.nature === 'unclassified').length,
    exposedToday: constatari.filter((c) => c.exposedToday === true).length,
    inTestCode: constatari.filter((c) => c.scope === 'test').length,
    blockedByEcosystem: constatari.filter((c) => c.method === 'blocked').length,
    nearestDeadline: cuTermen.map((c) => c.nearestDeadline).sort()[0] || null,
    euInventory2026: date <= U.deadlines.inventory ? 'this report is a dated inventory (the EU requirement for 31.12.2026)' : 'the EU inventory deadline (31.12.2026) has passed; this report is an inventory dated after it',
    ...(M ? { masPlan: { institution: M.name, deadline: M.plan, days: zile(date, M.plan), what: `a migration plan approved by the board or senior management, ${M.planTo} by ${M.plan} (proposed); the findings of this report are its first part, the inventory with the migration approach by priority; risk framework and procurement, interim controls, capability gaps and vendors remain to be written by the institution` } } : {}),
  };
  const vulnerabile = rezumat.keyExchange + rezumat.signatures + rezumat.unknownUse;
  // RC1 (2026-09-29): actiunile NECLASIFICATE nu sunt judecate; cu ele, raportul nu are voie sa spuna "fara algoritmi vulnerabili"
  rezumat.verdict = vulnerabile === 0 && rezumat.unclassified > 0
    ? `no action classified as vulnerable, but ${rezumat.unclassified} UNCLASSIFIED actions (not judged); the report cannot say that there is no vulnerable algorithm`
    : vulnerabile === 0
    ? 'no quantum-vulnerable public-key algorithm in what was measured'
    : `${vulnerabile} quantum-vulnerable assets; nearest deadline ${rezumat.nearestDeadline}${rezumat.exposedToday ? `; ${rezumat.exposedToday} exposed TODAY (harvest now, decrypt later)` : ''}${rezumat.unknownUse ? `; ${rezumat.unknownUse} of unknown use (exposure today not known)` : ''}${rezumat.inTestCode ? `; ${rezumat.inTestCode} in test code (not exposed today)` : ''}`;
  const raport = {
    v: 2, version: VERSIUNE, organization, date, risk: risk || null, cnsa: !!cnsa, ...(M ? { mas } : {}),
    regimes: Object.fromEntries(Object.entries(REGIMURI).filter(([k]) => (cnsa || k !== 'cnsa-2.0') && (M || k !== 'mas-proposed'))),
    plan: { version: plan.version || null, summary: plan.summary || null },
    summary: rezumat, findings: constatari,
    limits: [
      'The report covers only what was inventoried and scanned; an asset that was not measured does not appear, and its absence does not mean compliance.',
      'It is not a certification and not a legal opinion; the deadlines are those of the documents named, as read on the date written beside each.',
      'The NIST dates are those of its Cryptographic Algorithm Transitions page of December 30, 2026; they bind US federal use, and other organizations use them as a reference.',
      ...(M ? ['The Singapore dates are those of a circular that was still a proposal on the date read; its final text may differ.'] : []),
    ],
  };
  const evidenta = sha256Canonic(raport);
  const plic = buildProof('compliance', {
    subject: organization, policy: VERSIUNE, result: rezumat.verdict, evidenceHash: evidenta, createdAt: date + 'T00:00:00Z',
  });
  return { report: raport, envelope: plic, evidenceHash: evidenta };
}
export { raportConformitate as complianceReport };

// JSON canonic: chei sortate recursiv, fara spatii; amprenta lui e evidenceHash din plic
export function canonicJson(v) {
  if (Array.isArray(v)) return '[' + v.map(canonicJson).join(',') + ']';
  if (v && typeof v === 'object') return '{' + Object.keys(v).sort().map((k) => JSON.stringify(k) + ':' + canonicJson(v[k])).join(',') + '}';
  return JSON.stringify(v);
}
export const sha256Canonic = (o) => '0x' + crypto.createHash('sha256').update(canonicJson(o), 'utf8').digest('hex');

/** raportul primit e chiar cel legat de plic? (amprenta canonica == evidenceHash; plicul trece separat prin verify-proof.mjs) */
export function verificaRaport(raport, plic) {
  const e = plic && plic.statement && plic.statement.evidenceHash;
  if (!e) return { ok: false, reason: 'the envelope has no evidenceHash' };
  const h = sha256Canonic(raport);
  return h === String(e).toLowerCase() ? { ok: true } : { ok: false, reason: 'the report is NOT the one bound to the envelope', fingerprint: h, inEnvelope: e };
}
export { verificaRaport as verifyReport };

// DERIVAREA (revizia B2, 2026-10-21): legarea de plic spune numai CA raportul e cel legat, nu si ca e ce da generatorul. Plicul nu e semnat, deci
// cine tine raportul ii poate rescrie rezumatul ("no quantum-vulnerable public-key algorithm") peste constatari care spun altceva, il poate lega
// din nou, si legarea iese buna (masurat: judecata organizatiei dadea VALID si arata rezumatul rescris). Aici raportul se FACE INCA O DATA din
// propriile constatari, cu acelasi generator: fiecare constatare devine actiunea din care generatorul ar fi scris-o (natura ei, refacuta prin
// `natura`), iar rezumatul, termenele, zilele, expunerea, regimurile, limitele si declaratia plicului trebuie sa iasa EXACT cele primite.
// Ce nu se poate reface de aici: ca actiunile erau chiar cele ale planului real (asta e inventarul si scanarea, nu raportul).
const ACTIUNE_PE_NATURA = { 'key-exchange': { source: 'inventory', primitive: 'key-agree' }, signature: { source: 'inventory', primitive: 'signature' }, 'key-use-unknown': { source: 'inventory', primitive: '' } };
const json = (v) => JSON.parse(JSON.stringify(v === undefined ? null : v));
/** prima cale la care doua valori JSON difera, ca motivul sa spuna CE nu se reface */
function primaDiferenta(a, b, cale = '') {
  if (canonicJson(a) === canonicJson(b)) return null;
  if (a && b && typeof a === 'object' && typeof b === 'object' && Array.isArray(a) === Array.isArray(b)) {
    const chei = [...new Set([...Object.keys(a), ...Object.keys(b)])].sort();
    for (const k of chei) { const d = primaDiferenta(a[k], b[k], cale + (Array.isArray(a) ? `[${k}]` : (cale ? '.' : '') + k)); if (d) return d; }
  }
  return cale || '(the whole)';
}
/**
 * Raportul e ce da generatorul acesta pentru propriile lui constatari, data, risc si CNSA? { ok: true } | { ok: false, reason } | { ok: null, reason }
 * (null = alt generator: nu se poate reface de aici, deci nu se poate spune nici da, nici nu).
 */
export function verificaDerivarea(raport, plic) {
  if (!raport || typeof raport !== 'object' || Array.isArray(raport)) return { ok: false, reason: 'the report is not an object' };
  if (raport.version !== VERSIUNE) return { ok: null, reason: `the report says it was made by ${JSON.stringify(raport.version)}; this generator is ${VERSIUNE} and does not re-derive another` };
  if (!Array.isArray(raport.findings) || !raport.findings.every((f) => f && typeof f === 'object' && !Array.isArray(f))) return { ok: false, reason: 'the report has no list of findings' };
  const actiuni = [], cnsaCategories = Object.create(null);
  for (const f of raport.findings) {
    actiuni.push({ ref: f.ref, asset: f.asset, problem: f.problem, current: f.current, urgency: f.urgency, method: f.method, product: f.product, target: f.target, blocker: f.blocker, scope: f.scope,
      ...(Object.hasOwn(ACTIUNE_PE_NATURA, String(f.nature)) ? ACTIUNE_PE_NATURA[f.nature] : { source: null }) });
    for (const r of Array.isArray(f.regimes) ? f.regimes : []) if (r && r.regime === 'cnsa-2.0' && r.assumed === false && typeof r.category === 'string') cnsaCategories[f.ref] = r.category;
  }
  const p = raport.plan && typeof raport.plan === 'object' ? raport.plan : {};
  let d;
  try { d = raportConformitate({ plan: { version: p.version, summary: p.summary, actions: actiuni }, organization: raport.organization, risk: raport.risk === null ? undefined : raport.risk, date: raport.date, cnsa: raport.cnsa === true, cnsaCategories, mas: raport.mas }); }
  catch (e) { return { ok: false, reason: 'the report cannot be made again from its own findings: ' + String(e.message).slice(0, 160) }; }
  const unde = primaDiferenta(json(d.report), json(raport));
  if (unde) return { ok: false, reason: `the report is not what the report generator gives for its own findings (it differs at ${unde})` };
  const st = plic && plic.statement && typeof plic.statement === 'object' ? plic.statement : null;
  const undeP = primaDiferenta(json(d.envelope.statement), json(st));
  if (undeP) return { ok: false, reason: `the envelope's statement is not the one the generator writes for this report (it differs at statement.${undeP})` };
  return { ok: true };
}
