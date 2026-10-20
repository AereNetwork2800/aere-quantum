#!/usr/bin/env node
// genereaza-vectori.mjs: the conformance vectors, DERIVED from the producers and from evidence already recorded, never typed by hand.
//
//   node genereaza-vectori.mjs               rewrites vectori/ from: the producers run on fixed inputs (the AIP-23 kinds), the evidence
//                                            recorded on testnet 28001 beside the products (a receipt, five market timelines, a notarized
//                                            dataset commitment), and surse-proaspete.json (what needs a key, randomness or the chain)
//   node genereaza-vectori.mjs --verifica    regenerates in memory and compares with vectori/ byte for byte: LA ZI (0) or DIFERIT (1)
//   node genereaza-vectori.mjs --proaspat    completes surse-proaspete.json with what is MISSING from it (what is there stays, so the
//                                            vectors derived from it stay): keys made and discarded here sign a tree head (ML-DSA-65)
//                                            and its classical impostor (Ed25519), a random envelope nobody notarized, a small dataset
//                                            (random salts), the presentations of one identity credential with their forged siblings
//                                            (six hybrid key pairs), the SD-JWT and SD-JWT VC tokens, one Travel Rule exchange (with the
//                                            beneficiary's KEM key pair, test material declared at the scene), one compliance exchange,
//                                            the presentations of one credential with and without a request (2026-10-18),
//                                            the operation log of one machine with its forged siblings (2026-10-20),
//                                            and the transaction of the recorded receipt READ from testnet 28001 (two
//                                            eth_ calls; nothing is sent). With --tot everything is made anew; with --refa <name>
//                                            ONE source is made anew (its vectors change, the others stay byte for byte)
//
// A vector is { artifact, input, expected: { verdict, failed, levels } }. An INVALID vector names its `base` (a vector that is not
// INVALID) and its `mutation`: ONE operation (set, remove, add at one JSON path) applied to the base input, so that it differs from the
// base in exactly one place and must be refused for exactly the rules in `expected.failed`. Where the rule sits under a hash (an amount
// under the instruction hash, an order under an index root) one place is not reachable: the mutation is then made at the PRODUCER
// (`mutation.producer`), the commitments above it recomputed, and `mutation.changed` lists every path that moved.
// `exercises` are the rules an implementation must be able to judge to be scored on the vector; `requires: ['rpc-28001']` marks the
// vectors that need the testnet endpoint (run only with --online).
import fs from 'node:fs'; import os from 'node:os'; import path from 'node:path'; import crypto from 'node:crypto'; import { fileURLToPath } from 'node:url';
import { buildProof, KINDS } from '../proof-kinds/proof-kinds.mjs';
import { buildProofOfAi } from '../proof-of-ai/proof-of-ai.mjs';
import { definePolicy, checkAction, decisionEnvelope } from '../agents/agent-policy.mjs';
import { capDeArbore, dovadaIncludere, dovadaConsistenta } from '../verify-layer/jurnal-arbore.mjs';
import { hashIntrare, semneazaCap } from '../verify-layer/sidecar.mjs';
import { merkleTree } from '../verify-layer/arbore-merkle.mjs';
import * as RISC from '../payments/risc.mjs';
import * as BAZA from '../verifiable-data/baza.mjs';
import { newAgentIdentity, openLedger, agentIdFromKey, sessionId, canonical as canonicLedger } from '../agents/agent-ledger.mjs';
import { construieste as lantAI } from '../ai-trust/lant-de-incredere.mjs';
import * as ID from '../identity/identity.mjs';
import * as DV from '../device-identity/device.mjs';
import * as SJ from '../identity/sdjwt.mjs';
import * as SV from '../identity/sdjwt-vc.mjs';
import * as TR from '../identity/travel-rule.mjs';
// 2026-10-20 (B7): the operation log of a machine and its reputation. The log's fresh source is made by that component's own world (its
// producers); the reputation vectors are derived by that component's producer of them, from its fixed source, and taken through the forms here
import * as OP from '../device-operation/operation.mjs';
import * as OPL from '../device-operation/lume-operation.mjs';
import { construieste as vectoriReputatie } from '../device-operation/genereaza-vectori.mjs';
import { hartaPublica, LEVELS } from './reguli.mjs';

const AICI = path.dirname(fileURLToPath(import.meta.url));
const DIR = path.join(AICI, 'vectori'); const PROASPETE = path.join(AICI, 'surse-proaspete.json');
const DOV = { chitanta: new URL('../payments/dovezi/chitanta-28001-2026-10-02T1716Z.json', import.meta.url), piata: new URL('../market-settlement/dovezi/piata-28001-2026-10-02T1652Z.json', import.meta.url),
  date: new URL('../verifiable-data/dovezi/notarizare-28001-2026-10-02T0820Z.json', import.meta.url),
  lantAI: new URL('../ai-trust/dovezi/lant-28001-2026-10-02T0519Z.json', import.meta.url) };
// fixed inputs of the SD-JWT vectors (2026-10-18): the RFC 9901 vectors, and the tokens of @sd-jwt/core and @sd-jwt/sd-jwt-vc that the
// identity component's interop scripts derived from those libraries' real output (public test keys inside)
const FIX = { rfc: new URL('../identity/fixturi-rfc9901.json', import.meta.url), interop: new URL('../identity/interop/fixturi-interop-sdjwt.json', import.meta.url), interopVc: new URL('../identity/interop/fixturi-interop-sdjwt-vc.json', import.meta.url) };
const citeste = (u) => JSON.parse(fs.readFileSync(fileURLToPath(u), 'utf8'));
const clona = (x) => JSON.parse(JSON.stringify(x));
const sha256 = (b) => '0x' + crypto.createHash('sha256').update(b).digest('hex');
const HARTA = hartaPublica();
const RPC_28001 = process.env.AERE_CONFORMANCE_RPC_28001 || 'https://testnet-rpc.aere.network';

// ---------- one operation at one path ----------
export function aplica(input, op) {
  const c = clona(input); let o = c; const p = op.path;
  for (const k of p.slice(0, -1)) { if (o == null || !(k in Object(o))) throw new Error('mutation path not in the base: ' + p.join('.')); o = o[k]; }
  const k = p[p.length - 1];
  if (op.op === 'set') { if (!(k in Object(o))) throw new Error('set: nothing at ' + p.join('.')); o[k] = clona(op.value); }
  else if (op.op === 'add') { if (k in Object(o)) throw new Error('add: something already at ' + p.join('.')); o[k] = clona(op.value); }
  else if (op.op === 'remove') { if (!(k in Object(o))) throw new Error('remove: nothing at ' + p.join('.')); if (Array.isArray(o)) o.splice(k, 1); else delete o[k]; }
  else throw new Error('unknown op ' + op.op);
  return c;
}
const nivele = (failed, extra = {}) => {
  const n = Object.fromEntries(LEVELS.map((l) => [l, 'NOT_MEASURED'])); n.integrity = 'PASSED'; Object.assign(n, extra);
  for (const r of failed) { if (!HARTA[r]) throw new Error('a vector expects an unknown rule: ' + r); n[HARTA[r].level] = 'FAILED'; }
  return n;
};

const V = [];   // the vectors, in order
function valid(id, artifact, title, source, input, { exercises, requires = [], verdict = 'VALID', levels = {}, base = null, mutation = null }) {
  V.push({ v: 1, kind: 'aere-conformance-vector', id, artifact, title, source, requires, exercises: [...exercises].sort(), base, mutation, input, expected: { verdict, failed: [], levels: nivele([], levels) } });
  return input;
}
function invalid(id, title, bazaId, op, failed, { levels = {}, exercises = null, requires = null, producer = null } = {}) {
  const b = V.find((x) => x.id === bazaId); if (!b) throw new Error('no base ' + bazaId); if (b.expected.verdict === 'INVALID') throw new Error('the base of ' + id + ' is itself INVALID');
  const input = producer ? producer.input : aplica(b.input, op);
  const mutation = producer ? { producer: producer.note, changed: producer.changed } : op;
  V.push({ v: 1, kind: 'aere-conformance-vector', id, artifact: b.artifact, title, source: 'derived from ' + bazaId, requires: requires || b.requires, exercises: (exercises || b.exercises).slice().sort(), base: bazaId, mutation, input,
    expected: { verdict: 'INVALID', failed: [...failed].sort(), levels: nivele(failed, { ...b.expected.levels, ...levels }) } });
}

// ---------- the fresh sources: a key, randomness, the chain ----------
async function proaspat(tot, refa = []) {
  // what is already in surse-proaspete.json STAYS (the vectors derived from it stay byte for byte); only what is missing is made.
  // --tot remakes everything (other keys, other salts: every vector derived from the fresh sources changes).
  // --refa <name> remakes ONE source (its producers changed): the vectors derived from it change, every other vector stays.
  const P = !tot && fs.existsSync(PROASPETE) ? JSON.parse(fs.readFileSync(PROASPETE, 'utf8')) : { v: 1, kind: 'aere-conformance-fresh-sources', at: new Date().toISOString() };
  for (const n of refa) { if (!(n in PROASPETE_IN_PLUS)) throw new Error('--refa: no fresh source named ' + n + ' (one of: ' + Object.keys(PROASPETE_IN_PLUS).join(', ') + ')'); delete P[n]; }
  const AT = new Date().toISOString(); const facute = []; const INT = intrariKinds();
  if (!P.signedHead) { // a signed tree head: three envelopes in a hash-chained log, the head signed with an ML-DSA-65 key that exists only in this call
    let prev = '0x' + '00'.repeat(32);
    const jurnal = ['data', 'execution', 'time'].map((k, seq) => { const proof = buildProof(k, INT[k]); const hash = hashIntrare(seq, prev, proof); const e = { seq, prev, proof, hash }; prev = hash; return e; });
    const { privateKey } = crypto.generateKeyPairSync('ml-dsa-65');
    P.signedHead = capDeArbore(jurnal, { host: 'conformance', createdAt: AT, signKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }) }); facute.push('signedHead');
  }
  if (!P.classicalHead) { // the same head "signed" by a signer that used a CLASSICAL key and declared the post-quantum scheme (the key exists only in this call)
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519'); const h = clona(P.signedHead);
    h.signature = { scheme: 'ml-dsa-65', publicKey: publicKey.export({ type: 'spki', format: 'der' }).toString('base64'), signature: crypto.sign(null, Buffer.from(JSON.stringify(h.statement), 'utf8'), privateKey).toString('base64') };
    P.classicalHead = h; facute.push('classicalHead');
  }
  if (!P.fresh) { P.fresh = buildProof('data', { name: 'conformance-fresh', content: crypto.randomBytes(32).toString('hex'), createdAt: AT }); facute.push('fresh'); }   // an envelope nobody notarized
  if (!P.receiptTx) { // the transaction of the recorded receipt, read from the chain
    const ins = citeste(DOV.chitanta).instruction;
    const rpc = async (method, params) => { const r = await fetch(RPC_28001, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }), signal: AbortSignal.timeout(20000) }); if (!r.ok) throw new Error(method + ': HTTP ' + r.status); const j = await r.json(); if (j.error || !j.result) throw new Error(method + ': ' + JSON.stringify(j.error || 'no result')); return j.result; };
    const t = await rpc('eth_getTransactionByHash', [ins.txHash]); const rc = await rpc('eth_getTransactionReceipt', [ins.txHash]);
    P.receiptTx = { chainId: 28001, readAt: AT, tx: { from: t.from, to: t.to, value: t.value, blockHash: t.blockHash }, txReceipt: { status: rc.status, blockHash: rc.blockHash } }; facute.push('receiptTx');
  }
  if (!P.dataset) { // a small dataset: 12 records committed as version 1, 4 more as version 2
    const T = fs.mkdtempSync(path.join(os.tmpdir(), 'aere-conf-set-'));
    try {
      const TARI = ['RO', 'DE', 'FR', 'ES']; const rec = (n, de = 0) => Array.from({ length: n }, (_, j) => { const k = de + j; return { id: 'r' + k, country: TARI[k % 4], age: 20 + ((k * 7) % 40), email: 'u' + k + '@example.test', note: 'undisclosed-' + k }; });
      const db = BAZA.creeaza(path.join(T, 'set'), { name: 'conformance', indexes: ['country', 'age'] });
      BAZA.adauga(db, rec(12)); BAZA.angajeaza(db, { createdAt: '2026-10-03T00:00:00.000Z' }); BAZA.adauga(db, rec(4, 12)); BAZA.angajeaza(db, { createdAt: '2026-10-03T00:01:00.000Z' });
      const c1 = BAZA.versiune(db, 1), c2 = BAZA.versiune(db, 2);
      const cerute = []; const seed = 'conformance-sample'; const k = 4;
      await BAZA.esantioneaza({ url: 'vector://served', commitment: c2, k, seed, ia: async (u) => { cerute.push(Number(u.split('/').pop())); return null; } });
      P.dataset = { older: c1, newer: c2, record: BAZA.dovadaInregistrare(db, 2, 5, { fields: ['country', 'age'] }), answer: BAZA.interogheaza(db, 2, { field: 'age', from: 30, to: 45, fields: ['country'] }),
        consistency: BAZA.dovadaConsistenta(db, 1, 2), sample: { k, seed, served: Object.fromEntries(cerute.map((i) => [String(i), BAZA.dovadaInregistrare(db, 2, i, { fields: ['country'] })])) } };
      facute.push('dataset');
    } finally { fs.rmSync(T, { recursive: true, force: true }); }
  }
  for (const [nume, face] of Object.entries(PROASPETE_IN_PLUS)) if (!P[nume]) { P[nume] = await face(P, AT); facute.push(nume); }
  fs.writeFileSync(PROASPETE, JSON.stringify(P, null, 1) + '\n');
  console.log(path.basename(PROASPETE) + ': ' + (facute.length ? 'made now: ' + facute.join(', ') : 'nothing was missing') + '; kept: ' + Object.keys(P).filter((k) => !['v', 'kind', 'at'].includes(k) && !facute.includes(k)).join(', '));
}
/** more fresh sources, each made once: name -> async (P, AT) => value. The sections of the vectors below add theirs here. */
/** the audit log of the vectors: six envelopes of the fixed inputs in a hash chain (no key, no randomness: remade the same every time) */
function jurnalAudit(strica = null) {
  const INT = intrariKinds(); let prev = '0x' + '00'.repeat(32);
  return ['data', 'execution', 'time', 'identity', 'location', 'device'].map((k, seq) => { const proof = buildProof(k, INT[k]); if (strica) strica(seq, proof); const hash = hashIntrare(seq, prev, proof); const e = { seq, prev, proof, hash }; prev = hash; return e; });
}
/** the attested head of the first `count` entries, in the form the sidecar's attest-head writes */
function capAudit(log, count) {
  const statement = { v: 1, kind: 'aere-audit-head', host: 'conformance', count, head: count ? log[count - 1].hash : '0x' + '00'.repeat(32), createdAt: '2026-10-03T00:00:00Z' };
  return { v: 1, kind: 'aere-audit-head-attestation', statement, statementHash: sha256(Buffer.from(JSON.stringify(statement), 'utf8')) };
}
const PROASPETE_IN_PLUS = {
  // the ledger of ONE agent (its ML-DSA-65 key exists only in this call): four entries written through the ledger; the same ledger
  // with its fourth entry written by an agent that signs what the ledger would not write (an empty approvals list, a false decision,
  // a revocation entry without a revocation); and a ledger whose "agent identity" is a classical key
  agentLedger: async () => {
    const t0 = Math.floor(Date.now() / 1000) - 3600; const sha = (s) => crypto.createHash('sha256').update(Buffer.from(s, 'utf8')).digest('hex');
    const identity = newAgentIdentity(); const { policy, policyHash } = definePolicy({ agentId: identity.agentId, spend: { amount: '100', windowSeconds: 3600 }, recipients: ['0xbbbb'], tools: ['retrieval'] });
    const L = openLedger({ identity, policy, policyHash, now: () => t0 });
    L.record({ kind: 'tool', tool: 'retrieval' }); L.record({ kind: 'payment', to: '0xbbbb', amount: '40' }); L.record({ kind: 'payment', to: '0xbbbb', amount: '70' });
    const trei = L.export(); L.record({ kind: 'tool', tool: 'retrieval' }); const base = L.export();
    const intrare = (key, prev, seq, body) => { const b = { ...body, seq }; const signature = crypto.sign(null, Buffer.from(`${seq}|${prev}|${canonicLedger(b)}`, 'utf8'), key).toString('base64'); return { seq, prev, body: b, signature, hash: sha(`${seq}|${prev}|${canonicLedger(b)}|${signature}`) }; };
    const antet = { v: 2, agentId: identity.agentId, policyHash, session: trei.session }; const prev3 = trei.entries[2].hash;
    const cu = (body) => ({ ...trei, entries: [...trei.entries, intrare(identity.privateKey, prev3, 3, { ...antet, at: t0, ...body })] });
    const unealta = { kind: 'tool', tool: 'retrieval', at: t0 };
    const cl = crypto.generateKeyPairSync('ed25519'); const idCl = agentIdFromKey(cl.publicKey); const pc = definePolicy({ agentId: idCl, tools: ['retrieval'] }); const sesCl = sessionId(idCl, pc.policyHash);
    const clasic = { version: base.version, agentId: idCl, publicKeyPem: cl.publicKey.export({ type: 'spki', format: 'pem' }), policyHash: pc.policyHash, session: sesCl,
      entries: [intrare(cl.privateKey, '0'.repeat(64), 0, { v: 2, agentId: idCl, policyHash: pc.policyHash, session: sesCl, at: t0, action: unealta, decision: { allowed: true, reason: 'tool allowed' }, provenance: null })] };
    return { t0, policy, ledger: base,
      approvalsEmpty: cu({ action: unealta, decision: { allowed: true, reason: 'tool allowed' }, provenance: null, approvals: [] }),
      falseDecision: cu({ action: { kind: 'payment', to: '0xbbbb', amount: '10', at: t0 }, decision: { allowed: false, reason: 'refused by the agent' }, provenance: null }),
      revocationWithout: cu({ action: { kind: 'revocation', revokedAt: t0, at: t0 }, decision: { allowed: false, reason: 'revocation' }, provenance: null }),
      classical: { ledger: clasic, policy: pc.policy } };
  },
  // the head of the audit log signed by its operator (ML-DSA-65), by a classical key that declares ml-dsa-65, and the public key of
  // another operator; the private keys exist only in this call
  auditHead: async () => {
    const cap = capAudit(jurnalAudit(), 4); const op = crypto.generateKeyPairSync('ml-dsa-65'), alt = crypto.generateKeyPairSync('ml-dsa-65'), cl = crypto.generateKeyPairSync('ed25519');
    const pem = (k) => k.export({ type: 'spki', format: 'pem' });
    const clasic = { ...cap, signature: { scheme: 'ml-dsa-65', publicKey: cl.publicKey.export({ type: 'spki', format: 'der' }).toString('base64'), signature: crypto.sign(null, Buffer.from(JSON.stringify(cap.statement), 'utf8'), cl.privateKey).toString('base64') } };
    return { signed: semneazaCap(cap, op.privateKey.export({ type: 'pkcs8', format: 'pem' })), signerPem: pem(op.publicKey), otherSignerPem: pem(alt.publicKey), classical: clasic };
  },
  // three trust chains of ONE agent (its ML-DSA-65 key exists only in this call), without model attestation and runtime record:
  // an action the policy allows; the same action under a policy that does not list the tool (the ledger records the refusal);
  // an output dated a long time before its ledger entry
  aiTrust: async () => {
    const t1 = Math.floor(Date.now() / 1000) - 3600, iso = (t) => new Date(t * 1000).toISOString(); const identity = newAgentIdentity();
    const lant = (tools, outAt) => { const { policy, policyHash } = definePolicy({ agentId: identity.agentId, tools }); const ledger = openLedger({ identity, policy, policyHash, now: () => t1 });
      const proofOfAi = buildProofOfAi({ model: { name: 'example-model', version: '1.0' }, prompt: 'summarise document X', input: 'document X', output: 'a summary of document X', tools: ['model:example-model'], agentId: identity.agentId, requester: 'tester', createdAt: iso(outAt) });
      ledger.record({ kind: 'tool', tool: 'model:example-model', args: { promptHash: proofOfAi.statement.promptHash } }, { provenance: proofOfAi, at: t1 });
      return lantAI({ ledger: ledger.export(), policy: { policy, policyHash }, proofOfAi, createdAt: iso(t1) }); };
    return { allowed: lant(['model:example-model'], t1), refused: lant(['model:another-model'], t1), lateEntry: lant(['model:example-model'], t1 - 7200) };
  },
  // presentations of ONE credential (issuer, holder, a phone, a session key, a stranger and an impostor issuer: six hybrid key pairs
  // that exist only in this call), made by the identity producers (issueCredential, createStatusList, delegate, revokeDelegation,
  // present) at a fixed time, with the verifier's audience, nonce and clock; and the forged siblings that only a key holder can make:
  // a statement changed and signed again by the issuer, the holder or a delegate, with the published formulas (the purpose-separated
  // hybrid signature over the canonical statement; the sha256 of the canonical JSON as the hash)
  identity: async () => {
    const T0 = Math.floor(Date.now() / 1000) * 1000 - 3600000, zi = 86400; const at = (s) => new Date(T0 + s * 1000).toISOString(), la = (s) => new Date(T0 + s * 1000);
    const [iss, hol, phone, sess, strain, imp] = Array.from({ length: 6 }, () => ID.generateKeys());
    const AUD = 'https://verifier.example', NONCE = 'n-' + crypto.randomBytes(8).toString('hex'), LID = 'https://issuer.example/status/1', hashOf = ID.credentialHash;
    const afirmatii = { name: 'Ada Example', age_over_18: true, member_since: '2020', employer: 'Example Ltd' }, DZ = ['name', 'age_over_18', 'member_since'];
    const schimba = (c) => (c[0] === 'A' ? 'B' : 'A') + c.slice(1);
    const emite = (o = {}) => ID.issueCredential({ issuer: iss, holder: hol.public, type: 'ExampleMembership', claims: afirmatii, disclosable: DZ, validFrom: at(-zi), validUntil: at(1000 * zi), status: { list: LID, index: 42 }, decoys: 2, now: la(0), ...o });
    const { credential, disclosures } = emite();
    const cuCred = (c, dz = disclosures, o = {}) => ID.present({ credential: c, disclosures: dz, reveal: ['age_over_18', 'member_since'], presenter: hol, audience: AUD, nonce: NONCE, now: la(60), ...o });
    const resemneaza = (p, k, f) => { const q = clona(p); f(q); q.signature = ID.signText('presentation', ID.canonical(q.binding), k); return q; };
    const reemite = (c, k, f) => { const st = clona(c.statement); f(st); return { statement: st, signature: ID.signText('credential', ID.canonical(st), k) }; };
    const dzv = (nume, val, octeti = 16) => Buffer.from(JSON.stringify([crypto.randomBytes(octeti).toString('base64url'), nume, val]), 'utf8').toString('base64url');
    const direct = cuCred(credential); const cuDezvaluiri = (l) => resemneaza(direct, hol, (q) => { q.disclosures = l; q.binding.disclosuresHash = hashOf(l); });
    const lista = (o = {}) => ID.createStatusList({ issuer: iss, id: LID, validFrom: at(-3600), validUntil: at(zi), now: la(0), ...o });
    const curata = lista(); const fals = 'aere-id:' + '11'.repeat(20); const altId = 'urn:uuid:' + ['00000000', '0000', '4000', '8000', '000000000000'].join('-');   // the id of a credential that is not this one
    // the same claims from an issuer that names no status list (the impostor, and the issuer with a classical key)
    const faraStare = ID.issueCredential({ issuer: imp, holder: hol.public, type: 'ExampleMembership', claims: afirmatii, disclosable: DZ, validFrom: at(-zi), validUntil: at(1000 * zi), now: la(0) });
    const clasic = (() => { const a = crypto.generateKeyPairSync('ed25519'), b = crypto.generateKeyPairSync('ed25519'); const spki = (k) => k.publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
      const pub = { alg: ID.ALG, ed25519: spki(a), mldsa65: spki(b) }; const id = 'aere-id:' + crypto.createHash('sha256').update(Buffer.from(ID.canonical(pub), 'utf8')).digest('hex').slice(0, 40);
      const st = clona(faraStare.credential.statement); st.issuer = { id, keys: pub }; const m = Buffer.from('aere-identity/v1/credential\n' + ID.canonical(st), 'utf8');
      const c = { statement: st, signature: { alg: ID.ALG, ed25519: crypto.sign(null, m, a.privateKey).toString('base64'), mldsa65: crypto.sign(null, m, b.privateKey).toString('base64') } };
      return { issuerId: id, presentation: cuCred(c, faraStare.disclosures) }; })();
    const listaNecitibila = (() => { const st = clona(curata.statement); st.encodedList = Buffer.from('not gzip', 'utf8').toString('base64url'); return { statement: st, signature: ID.signText('status-list', ID.canonical(st), iss) }; })();
    const inClar = (() => { const enc = dzv('employer', 'Another Ltd'); const c = reemite(credential, iss, (st) => { st.sd = [...st.sd, ID.digestOf(enc)].sort(); });
      return resemneaza(cuCred(c), hol, (q) => { q.disclosures = [...q.disclosures, enc]; q.binding.disclosuresHash = hashOf(q.disclosures); }); })();
    const expirat = emite({ validFrom: at(-3 * zi), validUntil: at(-zi) }), inca = emite({ validFrom: at(zi), validUntil: at(2 * zi) });
    // delegation: the holder to a phone, the phone to a session key of ten minutes
    // the scope of a link: which credential ids, which disclosable claims, which audiences (built by position: the field is named in one place)
    const scopul = (iduri, afirm, publicuri) => Object.fromEntries([['credentials', iduri], ['claims', afirm], ['audiences', publicuri]]);
    const scop = scopul([credential.statement.id], ['age_over_18', 'member_since'], [AUD]), ingust = { ...scop, claims: ['age_over_18'] };
    const d1 = ID.delegate({ from: hol, to: phone.public, scope: scop, notBefore: at(0), notAfter: at(zi), maxDepth: 1, now: la(0) });
    const d2 = ID.delegate({ from: phone, to: sess.public, scope: ingust, notBefore: at(30), notAfter: at(600), maxDepth: 0, parent: d1, now: la(30) });
    const prezD = (lant, cheie, o = {}) => ID.present({ credential, disclosures, reveal: ['age_over_18'], presenter: cheie, delegations: lant, audience: AUD, nonce: NONCE, now: la(60), ...o });
    const una = (o = {}) => ID.delegate({ from: hol, to: phone.public, scope: scop, notBefore: at(0), notAfter: at(zi), maxDepth: 0, now: la(0), ...o });
    const veriga = (k, st0, f) => { const st = clona(st0); f(st); return { statement: st, signature: ID.signText('delegation', ID.canonical(st), k) }; };
    const delegat = prezD([d1, d2], sess); const d1z = una();
    const lung = (() => { const chei = [phone, sess]; let de = hol; const l = []; for (let i = 0; i < 9; i++) { const catre = chei[i % 2]; l.push(ID.delegate({ from: de, to: catre.public, scope: scop, notBefore: at(0), notAfter: at(zi), maxDepth: 0, now: la(0) })); de = catre; } return prezD(l, de); })();
    const semnaturaVerigii = (() => { const d = clona(una()); d.signature.mldsa65 = schimba(d.signature.mldsa65); return prezD([d], phone); })();
    return { at: at(0), audience: AUD, nonce: NONCE, now: at(65), later: at(3665), muchLater: at(4000 * zi), trusted: [iss.id], strangerId: strain.id,
      lists: { clean: curata, revoked: lista({ revoked: [42] }), unreadable: listaNecitibila, short: lista({ size: 8 }), otherIssuer: ID.createStatusList({ issuer: imp, id: LID, revoked: [42], validFrom: at(-3600), validUntil: at(zi), now: la(0) }), expired: lista({ revoked: [42], validFrom: at(-2 * zi), validUntil: at(-zi) }) },
      undisclosed: disclosures.find((e) => ID.decodeDisclosure(e).name === 'name'),
      direct, delegated: delegat,
      revocations: { byHolder: ID.revokeDelegation({ by: hol, delegation: d1, at: at(10), now: la(10) }), byGiver: ID.revokeDelegation({ by: phone, delegation: d2, at: at(40), now: la(40) }),
        byStranger: ID.revokeDelegation({ by: strain, delegation: d1, at: at(10), now: la(10) }), inTheFuture: ID.revokeDelegation({ by: hol, delegation: d1, at: at(zi), now: la(10) }) },
      forged: {
        issuerImpostor: cuCred(reemite(faraStare.credential, imp, (st) => { st.issuer.id = iss.id; }), faraStare.disclosures),
        issuerClassicalKey: clasic,
        holderId: resemneaza(cuCred(reemite(credential, iss, (st) => { st.holder.id = fals; })), hol, (q) => { q.binding.presenter.id = fals; }),
        credentialSignatureMlDsa: cuCred((() => { const c = clona(credential); c.signature.mldsa65 = schimba(c.signature.mldsa65); return c; })()),
        credentialSignatureEd25519: cuCred((() => { const c = clona(credential); c.signature.ed25519 = schimba(c.signature.ed25519); return c; })()),
        claimEdited: cuCred((() => { const c = clona(credential); c.statement.claims.employer = 'Another Ltd'; return c; })()),
        expired: cuCred(expirat.credential, expirat.disclosures), notYetValid: cuCred(inca.credential, inca.disclosures),
        sdTwice: cuCred(reemite(credential, iss, (st) => { st.sd = [...st.sd, st.sd[0]].sort(); })),
        disclosureShortSalt: cuDezvaluiri([...direct.disclosures, dzv('nickname', 'x', 8)]),
        disclosureFabricated: cuDezvaluiri([...direct.disclosures, dzv('age_over_21', true)]),
        disclosureTwice: cuDezvaluiri([direct.disclosures[0], direct.disclosures[0], direct.disclosures[1]]),
        disclosureOverPlain: inClar,
        claimName: cuCred(reemite(credential, iss, (st) => { st.claims['bad name'] = 'x'; })),
        otherCredential: resemneaza(direct, hol, (q) => { q.binding.credentialHash = hashOf(emite().credential); }),
        stranger: cuCred(credential, disclosures, { presenter: strain }),
        createdAt: resemneaza(direct, hol, (q) => { q.binding.createdAt = 'yesterday'; }),
        chainUnsigned: resemneaza(delegat, sess, (q) => { q.binding.delegations = []; }),
        chainNine: lung,
        linkForm: prezD([veriga(hol, d1z.statement, (st) => { st.kind = 'aere-delegation-v0'; })], phone),
        linkIds: resemneaza(prezD([veriga(hol, d1z.statement, (st) => { st.to.id = fals; })], phone), phone, (q) => { q.binding.presenter.id = fals; }),
        linkFromStranger: prezD([ID.delegate({ from: strain, to: phone.public, scope: scop, notBefore: at(0), notAfter: at(zi), now: la(0) })], phone),
        linkNoParent: prezD([d1, ID.delegate({ from: phone, to: sess.public, scope: ingust, notBefore: at(30), notAfter: at(600), maxDepth: 0, now: la(30) })], sess),
        linkSignature: semnaturaVerigii,
        linkScopeUnknownField: prezD([veriga(hol, d1z.statement, (st) => { st.scope.extra = ['x']; })], phone),
        linkScopeUnsorted: prezD([veriga(hol, d1z.statement, (st) => { st.scope.claims = ['member_since', 'age_over_18']; })], phone),
        linkExpired: prezD([una({ notBefore: at(-7200), notAfter: at(-3600) })], phone),
        linkDepthZero: prezD([d1z, veriga(phone, d2.statement, (st) => { st.parent = ID.delegationHash(d1z); })], sess),
        linkDepthNegative: prezD([d1z, veriga(phone, d2.statement, (st) => { st.parent = ID.delegationHash(d1z); st.maxDepth = -1; })], sess),
        linkWidens: prezD([d1, veriga(phone, d2.statement, (st) => { st.scope.claims = '*'; })], sess),
        linkOtherCredential: prezD([una({ scope: scopul([altId], scop.claims, scop.audiences) })], phone),
        linkOtherClaims: prezD([una({ scope: ingust })], phone, { reveal: ['age_over_18', 'name'] }),
        linkOtherAudience: prezD([una({ scope: { ...scop, audiences: ['https://other.example'] } })], phone) } };
  },
  // a device (roadmap 31): one manufacturer, two owners, a second identity the first owner sells to, a stranger, another manufacturer,
  // a device key and a clone's key (six hybrid key pairs and two ML-DSA-65 keys that exist only in this call), every link made by the
  // producers of the device module at a fixed time; and the forged siblings only a key holder can make, signed again with the
  // published formulas (signLink, signAttestation)
  device: async () => {
    const T0 = Math.floor(Date.now() / 1000) * 1000 - 3600000, zi = 86400; const at = (s) => new Date(T0 + s * 1000).toISOString(), la = (s) => new Date(T0 + s * 1000);
    const [mfr, op, buyer, strain, imp, second] = Array.from({ length: 6 }, () => ID.generateKeys()); const dev = DV.generateDeviceKey(), clone = DV.generateDeviceKey();
    const AUD = 'https://gateway.example', NONCE = 'n-' + crypto.randomBytes(8).toString('hex'), LID = 'https://manufacturer.example/status/1', MODEL = 'AX-200';
    // the firmware image and its Proof of Software attestation are the fixtures of the device module (the attestation was written by the Proof of Software tool)
    const IMG1 = Buffer.from('conformance firmware 1.0.0', 'utf8'), IMG2 = fs.readFileSync(fileURLToPath(new URL('../device-identity/fixturi/firmware-2.0.0.bin', import.meta.url))), POS = citeste(new URL('../device-identity/fixturi/atestare-firmware.json', import.meta.url));
    const face = (o = {}) => DV.manufacture({ manufacturer: mfr, deviceKey: dev.publicKey, model: MODEL, serial: 'SN-0001', validFrom: at(-30 * zi), validUntil: at(3650 * zi), status: { list: LID, index: 7 }, now: la(-30 * zi), ...o });
    const cred = face(); const lista = (o = {}) => ID.createStatusList({ issuer: mfr, id: LID, validFrom: at(-3600), validUntil: at(zi), now: la(-3600), ...o });
    const rel = (o = {}) => DV.releaseFirmware({ signer: mfr, model: MODEL, version: '2.0.0', sequence: 2, image: IMG2, now: la(-5 * zi), ...o });
    const fw2 = rel(), fw1 = rel({ version: '1.0.0', sequence: 1, image: IMG1, now: la(-20 * zi) });
    const pol = (o = {}) => DV.firmwarePolicy({ manufacturer: mfr, model: MODEL, minSequence: 1, validFrom: at(-3600), validUntil: at(zi), now: la(-3600), ...o });
    const t1 = DV.transferOwnership({ from: mfr, to: op.public, manufacture: cred, now: la(-10 * zi) }), t2 = DV.transferOwnership({ from: op, to: buyer.public, manufacture: cred, transfers: [t1], now: la(-2 * zi) });
    const cap0 = DV.ownershipHead(cred), cap1 = DV.ownershipHead(cred, [t1]);
    const aut = (owner, cap, o = {}) => DV.authorize({ owner, deviceId: dev.deviceId, ownership: cap, actions: ['door.unlock', 'telemetry.publish'], notBefore: at(-zi), notAfter: at(zi), now: la(-zi), ...o });
    // a status record: the manufacturer signs as the manufacturer of the credential (no ownership head), anybody else under the head given
    const stare = (by, state, seq, cap, o = {}) => DV.statusRecord({ by, state, seq, validUntil: at(zi), now: la(-600), ...(by === mfr ? { manufacture: cred } : { deviceId: dev.deviceId, ownership: cap }), ...o });
    const atest = (o = {}) => DV.attest({ device: dev, nonce: NONCE, audience: AUD, firmware: fw2, ownership: cap1, action: 'telemetry.publish', now: la(60), ...o });
    const A1 = aut(op, cap1), X1 = atest(); const plic = DV.proofOfDevice(X1, buildProof);
    const reSemn = (scop, link, k, f) => { const st = clona(link.statement); f(st); return { statement: st, signature: DV.signLink(scop, st, k) }; };
    const reCred = (c, k, f) => { const st = clona(c.statement); f(st); return { statement: st, signature: ID.signText('credential', ID.canonical(st), k) }; };
    const reAtest = (x, f) => { const st = clona(x.statement); f(st); return { statement: st, signature: DV.signAttestation(st, dev) }; };
    const fals = 'aere-id:' + '11'.repeat(20);
    // sold on: the first owner transfers the device to a second identity (a buyer, or another key of its own: the chain cannot tell)
    const tx = DV.transferOwnership({ from: op, to: second.public, manufacture: cred, transfers: [t1], now: la(-300) }), capx = DV.ownershipHead(cred, [t1, tx]);
    // sold, and bought back: the first owner owns the device again, under a third head
    const t3 = DV.transferOwnership({ from: buyer, to: op.public, manufacture: cred, transfers: [t1, t2], now: la(-zi) }), cap3 = DV.ownershipHead(cred, [t1, t2, t3]);
    const credAlt = face({ deviceKey: clone.publicKey, serial: 'SN-0002', status: { list: LID, index: 8 } });   // ANOTHER device of the same manufacturer
    const clasic = (() => { const ed = crypto.generateKeyPairSync('ed25519'); const spki = ed.publicKey.export({ type: 'spki', format: 'der' }).toString('base64'); const id = 'aere-device:' + crypto.createHash('sha256').update(Buffer.from(spki, 'base64')).digest('hex').slice(0, 40);
      const st = clona(X1.statement); st.key = spki; st.deviceId = id;
      return { credential: reCred(cred, mfr, (s) => { s.claims.deviceKey = spki; s.claims.deviceId = id; }), attestation: { statement: st, signature: { alg: 'ml-dsa-65', value: crypto.sign(null, Buffer.from('aere-device/v1/attestation\n' + ID.canonical(st), 'utf8'), ed.privateKey).toString('base64') } } }; })();
    const lung = (() => { const l = []; let de = mfr; const chei = [op, buyer]; for (let i = 0; i < 65; i++) { const catre = chei[i % 2]; l.push(DV.transferOwnership({ from: de, to: catre.public, manufacture: cred, transfers: l, now: la(-10 * zi + i) })); de = catre; } return l; })();
    // ---- (2026-10-06, after a second adversarial review) one input for each condition that had none: the order of a list, an ending
    // 30 s past, a form the producers refuse to write (signed by hand with the published formulas), a device id written otherwise
    const r2 = (() => {
      const LID2 = 'https://manufacturer.example/status/2';
      const rehash = (o) => { o.statementHash = sha256(Buffer.from(JSON.stringify(o.statement), 'utf8')); return o; };
      const notPoS = (() => { const a = clona(POS); a.statement.kind = 'aere-proof-of-something-else'; return rehash(a); })();
      const idMare = 'aere-device:' + dev.deviceId.slice('aere-device:'.length).toUpperCase();
      // the same device key certified by ANOTHER manufacturer, which then says the device is retired
      const credImp = DV.manufacture({ manufacturer: imp, deviceKey: dev.publicKey, model: MODEL, serial: 'SN-0001', validFrom: at(-zi), validUntil: at(3650 * zi), now: la(-zi) });
      return {
        trustedBoth: [mfr.id, imp.id],
        records: { suspendedFive: stare(op, 'suspended', 5, cap1), activeThree: stare(op, 'active', 3, cap1), activeFive: stare(op, 'active', 5, cap1), activeSix: stare(op, 'active', 6, cap1),
          activeNumberNotWhole: reSemn('status', stare(op, 'active', 1, cap1), op, (s) => { s.seq = 1.5; }), suspendedNumberAsText: reSemn('status', stare(op, 'suspended', 7, cap1), op, (s) => { s.seq = '7'; }),
          activeExpired30s: stare(op, 'active', 1, cap1, { now: la(-3600), validUntil: at(35) }),
          activeValidityWithOffset: reSemn('status', stare(op, 'active', 1, cap1), op, (s) => { s.validUntil = s.validUntil.slice(0, -1) + '+03:00'; }),
          retiredByManufacturerUpperCaseId: reSemn('status', stare(mfr, 'retired', 1, null), mfr, (s) => { s.deviceId = idMare; }),
          activeUpperCaseId: reSemn('status', stare(op, 'active', 1, cap1), op, (s) => { s.deviceId = idMare; }),
          retiredByOwnerIdWithSpace: reSemn('status', stare(op, 'retired', 3, cap1), op, (s) => { s.deviceId = dev.deviceId + ' '; }),
          retiredByOtherManufacturer: DV.statusRecord({ by: imp, manufacture: credImp, state: 'retired', seq: 1, validUntil: at(zi), now: la(-600) }) },
        lists: { otherId: ID.createStatusList({ issuer: mfr, id: LID2, validFrom: at(-3600), validUntil: at(zi), now: la(-3600) }),
          otherIdRevoked: ID.createStatusList({ issuer: mfr, id: LID2, revoked: [7], validFrom: at(-3600), validUntil: at(zi), now: la(-3600) }), expired30s: lista({ validFrom: at(-3 * zi), validUntil: at(35), now: la(-3 * zi) }) },
        policies: { floorNegative: reSemn('firmware-policy', pol(), mfr, (s) => { s.minSequence = -1; }), expired30s: pol({ validFrom: at(-7200), validUntil: at(35), now: la(-7200) }) },
        manufactureExpired30s: face({ validUntil: at(35) }), manufactureBeginsInTolerance: face({ validFrom: at(95) }),
        manufactureSelectiveDisclosure: reCred(cred, mfr, (s) => { s.sd = ['x']; }),
        firmwareNamesNotProofOfSoftware: reSemn('firmware', rel(), mfr, (s) => { s.softwareAttestationHash = notPoS.statementHash; }), notProofOfSoftware: notPoS,
        authorizationEndWithoutZone: reSemn('authorization', A1, op, (s) => { s.notAfter = s.notAfter.slice(0, -1); }),
        attestationOld330s: atest({ now: la(-265) }), attestationOld300s: atest({ now: la(-235) }),
        envelopeStatementOtherKind: (() => { const e = clona(plic); e.statement.kind = 'aere-proof-of-something-else'; return rehash(e); })(),
        chainOf64: lung.slice(0, 64) };
    })();
    return { r2, at: at(0), now: at(65), later: at(3665), audience: AUD, nonce: NONCE, trusted: [mfr.id], strangerId: strain.id,
      manufacture: cred, firmware: fw2, firmwareWithSoftware: rel({ softwareAttestation: POS }), software: POS, transfers: [t1, t2], authorization: A1, attestation: X1, envelope: plic,
      reading: { statementHash: plic.statementHash, at: Math.floor((T0 + 100000) / 1000), chainId: 28001 }, readingEarlier: Math.floor((T0 - 600000) / 1000),
      lists: { clean: lista(), revoked: lista({ revoked: [7] }), unreadable: (() => { const st = clona(lista().statement); st.encodedList = Buffer.from('not gzip', 'utf8').toString('base64url'); return { statement: st, signature: ID.signText('status-list', ID.canonical(st), mfr) }; })(),
        // a list with the same id signed by ANOTHER manufacturer (it recalls the device), and the manufacturer's own list, expired
        byAnotherManufacturer: ID.createStatusList({ issuer: imp, id: LID, revoked: [7], validFrom: at(-3600), validUntil: at(zi), now: la(-3600) }), expired: lista({ validFrom: at(-3 * zi), validUntil: at(-zi), now: la(-3 * zi) }),
        // the manufacturer's list, recalling the device, with a validity that is not a time (signed by hand)
        validityNotATime: (() => { const st = clona(lista({ revoked: [7] }).statement); st.validUntil = 'next year'; return { statement: st, signature: ID.signText('status-list', ID.canonical(st), mfr) }; })() },
      policies: { current: pol(), floorThree: pol({ minSequence: 3 }), retracts: pol({ retracted: [fw2.statement.digest] }),
        // a policy of the manufacturer for ANOTHER model; one that expired; and one signed by hand whose retracted entry is the 64 hex digits of this release without 0x (the producer refuses to write it)
        otherModel: pol({ model: 'BX-1', minSequence: 0 }), expired: pol({ validFrom: at(-7200), validUntil: at(-10), now: la(-7200) }),
        retractedNotADigest: reSemn('firmware-policy', pol(), mfr, (s) => { s.retracted = [fw2.statement.digest.slice(2)]; }),
        // one not in force yet; two more that cannot be read (signed by hand); and one whose tooling wrote the retracted digest in upper case
        notYet: pol({ validFrom: at(zi), validUntil: at(2 * zi) }), floorNotANumber: reSemn('firmware-policy', pol(), mfr, (s) => { s.minSequence = '1'; }), validityNotATime: reSemn('firmware-policy', pol(), mfr, (s) => { s.validUntil = 'next week'; }),
        retractsUpperCase: reSemn('firmware-policy', pol(), mfr, (s) => { s.retracted = ['0x' + fw2.statement.digest.slice(2).toUpperCase()]; }),
        // a policy of a version this verifier does not read (it retracts the release), signed by hand
        otherVersion: reSemn('firmware-policy', pol({ retracted: [fw2.statement.digest] }), mfr, (s) => { s.v = 2; }) },
      records: { active: stare(op, 'active', 1, cap1), retiredByManufacturer: stare(mfr, 'retired', 1, null), suspendedByOwner: stare(op, 'suspended', 2, cap1), retiredByStranger: stare(strain, 'retired', 9, cap1), activeLaterByOwner: stare(op, 'active', 9, cap1),
        retiredByOwner: stare(op, 'retired', 3, cap1),
        // the owner's retirement in a record that names NO ownership head: signed by hand with the published formula (the producer refuses to write one)
        retiredByOwnerNoHead: reSemn('status', stare(op, 'retired', 3, cap1), op, (s) => { s.ownership = null; }),
        // the owner's keys under an id they do not derive; the manufacturer's retirement of ANOTHER device; a retirement the manufacturer dated 120 s after the verifier's clock
        retiredOwnerKeysOtherId: reSemn('status', stare(op, 'retired', 9, cap1), op, (s) => { s.by.id = fals; }),
        retiredOtherDevice: DV.statusRecord({ by: mfr, manufacture: credAlt, state: 'retired', seq: 1, validUntil: at(zi), now: la(-600) }),
        retiredByManufacturerAhead: stare(mfr, 'retired', 1, null, { now: la(185) }),
        // after the sale to the second identity: its own "active"; and what the FIRST owner signed (before the sale, under its own head; and under the new head)
        activeBySecond: stare(second, 'active', 1, capx, { now: la(-100) }), retiredByFirstOwner: stare(op, 'retired', 1, cap1, { now: la(-900) }), suspendedByFirstOwner: stare(op, 'suspended', 1, cap1, { now: la(-900) }),
        retiredByFirstOwnerUnderNewHead: stare(op, 'retired', 2, capx, { now: la(-50) }),
        // bought back: the owner's "active" under its third head
        activeUnderThirdHead: stare(op, 'active', 1, cap3),
        // suspension and time: a suspension by the manufacturer; one of the owner whose record has expired; an "active" that has expired; a
        // second record of the owner with the number of its "active" that says suspended; a retirement whose date is not a time (signed by
        // hand); a retirement the manufacturer dated 30 s after the verifier's clock (inside the tolerance)
        suspendedByManufacturer: stare(mfr, 'suspended', 1, null), suspendedByOwnerExpired: stare(op, 'suspended', 2, cap1, { now: la(-3 * zi), validUntil: at(-zi) }), activeExpired: stare(op, 'active', 1, cap1, { now: la(-3 * zi), validUntil: at(-zi) }),
        suspendedSameNumber: stare(op, 'suspended', 1, cap1), retiredByManufacturerNoDate: reSemn('status', stare(mfr, 'retired', 1, null), mfr, (s) => { s.at = 'yesterday'; }), retiredByManufacturerJustAhead: stare(mfr, 'retired', 1, null, { now: la(95) }),
        // a record of the manufacturer in a version this verifier does not read (it says retired), signed by hand
        retiredByManufacturerOtherVersion: reSemn('status', stare(mfr, 'retired', 1, null), mfr, (s) => { s.v = 2; }) },
      resold: { transfers: [t1, tx], authorization: aut(second, capx, { now: la(-200), notBefore: at(-200) }), attestation: atest({ ownership: capx }) },
      boughtBack: { transfers: [t1, t2, t3], authorization: aut(op, cap3, { now: la(-3600), notBefore: at(-3600) }), attestation: atest({ ownership: cap3 }) },
      attestationJustAhead: atest({ now: la(95) }),
      forged: {
        manufactureNotYet: face({ validFrom: at(zi) }),
        manufactureHolderOtherId: reCred(cred, mfr, (s) => { s.holder = { id: fals, keys: mfr.public }; }), manufactureHolderOtherKeys: reCred(cred, mfr, (s) => { s.holder = { id: mfr.id, keys: op.public }; }),
        deviceKeyNotCanonical: reCred(cred, mfr, (s) => { s.claims.deviceKey = dev.publicKey + '='; }), attestationKeyNotCanonical: reAtest(X1, (s) => { s.key = dev.publicKey + '='; }),
        transferGiverId: reSemn('transfer', t1, mfr, (s) => { s.from.id = fals; }), transferPosition: reSemn('transfer', t2, op, (s) => { s.seq = 7; }),
        authorizationNotYet: aut(op, cap1, { notBefore: at(3600) }), authorizationAfterAttestation: aut(op, cap1, { notBefore: at(123) }), authorizationEndedBetween: aut(op, cap1, { notAfter: at(62) }),
        attestationOtherSequence: atest({ firmware: { digest: fw2.statement.digest, sequence: 9 } }), attestationOtherDigest: atest({ firmware: { digest: fw1.statement.digest, sequence: 2 } }),
        attestationAhead: atest({ now: la(185) }),
        // an attestation dated 35 s ahead (inside the tolerance), for the two conditions of the authorization window that need one
        attestationAheadInTolerance: atest({ now: la(100) }), authorizationBeginsAfterTolerance: aut(op, cap1, { notBefore: at(135) }), authorizationEndsBeforeAttestation: aut(op, cap1, { notAfter: at(66) }),
        transferFuture: reSemn('transfer', t2, op, (s) => { s.at = at(30 * zi); }),
        manufactureHardwareRoot: reCred(cred, mfr, (s) => { s.claims.hardwareRoot = { type: 'ek-certificate', evidence: 'AAAA' }; }),
        firmwareSignerId: reSemn('firmware', fw2, mfr, (s) => { s.signer.id = fals; }), authorizationOwnerId: reSemn('authorization', A1, op, (s) => { s.owner.id = fals; }),
        manufacturerImpostor: reCred(DV.manufacture({ manufacturer: imp, deviceKey: dev.publicKey, model: MODEL, serial: 'SN-0001', validFrom: at(-30 * zi), validUntil: at(3650 * zi), status: { list: LID, index: 7 }, now: la(-30 * zi) }), imp, (s) => { s.issuer.id = mfr.id; s.holder.id = mfr.id; }),
        manufactureHolder: reCred(cred, mfr, (s) => { s.holder = { id: op.id, keys: op.public }; }),
        manufactureExpired: face({ validFrom: at(-30 * zi), validUntil: at(-zi) }),
        deviceKeyClassical: clasic.credential, attestationClassical: clasic.attestation,
        deviceId: reCred(cred, mfr, (s) => { s.claims.deviceId = clone.deviceId; }),
        manufactureTime: reCred(cred, mfr, (s) => { s.validUntil = 'next year'; }),
        firmwareByStranger: DV.releaseFirmware({ signer: strain, model: MODEL, version: '2.0.0', sequence: 2, image: IMG2, now: la(-5 * zi) }),
        firmwareOtherModel: rel({ model: 'BX-1' }),
        firmwareOld: fw1, attestationOfOld: atest({ firmware: fw1 }),
        transferFromFormerOwner: reSemn('transfer', t2, mfr, (s) => { s.from = { id: mfr.id, keys: mfr.public }; }),
        transferPrev: reSemn('transfer', t2, op, (s) => { s.prev = cap0; }),
        transferBackdated: reSemn('transfer', t2, op, (s) => { s.at = at(-20 * zi); }),
        transferOtherDevice: reSemn('transfer', t2, op, (s) => { s.deviceId = clone.deviceId; }),
        transferIds: reSemn('transfer', t2, op, (s) => { s.to.id = fals; }),
        transferByStranger: { statement: t2.statement, signature: DV.signLink('transfer', t2.statement, strain) },
        chainLong: lung,
        authorizationByFormerOwner: aut(mfr, cap1), authorizationOldHead: aut(op, cap0), authorizationExpired: aut(op, cap1, { notBefore: at(-2 * zi), notAfter: at(-3600) }),
        authorizationOtherAction: aut(op, cap1, { actions: ['door.unlock'] }), authorizationOtherDevice: DV.authorize({ owner: op, deviceId: clone.deviceId, ownership: cap1, actions: ['door.unlock', 'telemetry.publish'], notBefore: at(-zi), notAfter: at(zi), now: la(-zi) }),
        authorizationPurpose: { statement: A1.statement, signature: DV.signLink('status', A1.statement, op) },
        cloneOwnId: DV.attest({ device: clone, nonce: NONCE, audience: AUD, firmware: fw2, ownership: cap1, action: 'telemetry.publish', now: la(60) }),
        cloneClaimsId: (() => { const st = clona(X1.statement); st.key = clone.publicKey; return { statement: st, signature: DV.signAttestation(st, clone) }; })(),
        cloneSigns: { statement: X1.statement, signature: DV.signAttestation(X1.statement, clone) },
        attestationOldHead: atest({ ownership: cap0 }),
        hardwareRoot: (() => { const st = clona(X1.statement); st.hardwareRoot = { type: 'tpm2-quote', evidence: 'AAAA' }; return { statement: st, signature: DV.signAttestation(st, dev) }; })(),
        envelopeOfAnother: DV.proofOfDevice(atest({ now: la(61) }), buildProof) } };
  },
  // an SD-JWT (RFC 9901) issued with AERE keys (an issuer, a holder, a stranger: three hybrid key pairs that exist only in this call) at a
  // fixed time, presented to one verifier, and the forged siblings only a key holder can make (signed again with the issuer or holder key)
  sdjwt: async () => {
    const NOW = Math.floor(Date.now() / 1000) - 3600; const iso = (s) => new Date(s * 1000).toISOString();
    const iss = ID.generateKeys(), hol = ID.generateKeys(), strain = ID.generateKeys();
    const AUD = 'https://verifier.example', NONCE = 'n-' + crypto.randomBytes(8).toString('hex'), ISS = 'https://issuer.example';
    const CL = { given_name: 'Ada', family_name: 'Example', age_over_18: true, nationalities: ['RO', 'DE'], address: { locality: 'Cluj', country: 'RO' } };
    // 2026-10-19 (AIP-25 C1): the recorded source used the Ed25519 half of these AERE keys by default; it is asked for explicitly now
    const emite = (o = {}) => SJ.issueSdJwt({ alg: 'EdDSA', holderAlg: 'EdDSA', classicalHalf: true, issuer: iss, holder: hol, claims: CL, disclosable: ['given_name', 'family_name', 'age_over_18'], arrayDisclosable: ['nationalities'], iss: ISS, iat: NOW, exp: NOW + 365 * 86400, decoys: 2, ...o });
    const arata = (sd, reveal, o = {}) => SJ.presentSdJwt({ classicalHalf: true, sdJwt: sd, reveal, holder: hol, audience: AUD, nonce: NONCE, iat: NOW, ...o });
    const b64u = (x) => Buffer.from(x).toString('base64url'); const dec = (s) => JSON.parse(Buffer.from(s, 'base64url').toString('utf8'));
    const jwtDin = (antet, corp, cheie = iss.privat.ed25519) => { const cap = b64u(JSON.stringify(antet)) + '.' + b64u(JSON.stringify(corp)); return cap + '.' + b64u(crypto.sign(null, Buffer.from(cap), cheie)); };
    const sha = (d) => crypto.createHash('sha256').update(d).digest('base64url');
    const E = emite(), M = emite({ alg: 'ML-DSA-65', holderAlg: 'ML-DSA-65' });
    const direct = arata(E.sdJwt, ['age_over_18', { element: 'RO', in: 'nationalities' }]);
    const corp = dec(E.sdJwt.split('~')[0].split('.')[1]);
    const bazaDirect = direct.split('~').slice(0, -1).join('~') + '~';
    const kbPeste = (baza, corpKb = {}, cheie = hol.privat.ed25519, antet = { alg: 'EdDSA', typ: 'kb+jwt' }) => baza + jwtDin(antet, { iat: NOW, aud: AUD, nonce: NONCE, sd_hash: sha(baza), ...corpKb }, cheie);
    // a hand-made issuer-signed JWT (EdDSA, typ aere+sd-jwt, cnf = the holder key), no key binding
    const jeton = (extra, antet = { alg: 'EdDSA', typ: SJ.TYP }) => jwtDin(antet, { iss: ISS, iat: NOW, exp: NOW + 365 * 86400, _sd_alg: 'sha-256', cnf: { jwk: SJ.publicJwk(hol, 'EdDSA', { classicalHalf: true }) }, ...extra }) + '~';
    const dz = (c) => { const d = b64u(JSON.stringify(c)); return { d, dg: sha(d) }; };
    const d1 = dz(['salt-1', 'a', 1]), dSd = dz(['salt-2', '_sd', ['x']]), dRole = dz(['salt-3', 'role', 'admin']), dUnu = dz(['only-a-salt']);
    return { now: iso(NOW + 60), later: iso(NOW + 3660), muchLater: iso(NOW + 400 * 86400), audience: AUD, nonce: NONCE, issuer: ISS,
      issuerJwk: SJ.publicJwk(iss, 'EdDSA', { classicalHalf: true }), issuerJwkMlDsa: SJ.publicJwk(iss, 'ML-DSA-65'), holderJwk: SJ.publicJwk(hol, 'EdDSA', { classicalHalf: true }),
      issued: E.sdJwt, direct, directMlDsa: arata(M.sdJwt, ['age_over_18'], { holderAlg: 'ML-DSA-65' }),
      forged: {
        kbStranger: arata(E.sdJwt, ['age_over_18'], { holder: strain }),
        kbNoNonce: kbPeste(bazaDirect, { nonce: undefined }),
        kbTypJwt: kbPeste(bazaDirect, {}, hol.privat.ed25519, { alg: 'EdDSA', typ: 'JWT' }),
        kbExpired: kbPeste(bazaDirect, { exp: NOW - 100 }),
        kbNoCnf: kbPeste(jwtDin({ alg: 'EdDSA', typ: SJ.TYP }, { iss: ISS, iat: NOW, exp: NOW + 1000, _sd_alg: 'sha-256' }) + '~'),
        expired: arata(emite({ exp: NOW - 1 }).sdJwt, ['age_over_18']),
        notYet: arata(emite({ nbf: NOW + 3600 }).sdJwt, ['age_over_18']),
        digestTwice: jeton({ _sd: [d1.dg, d1.dg] }) + d1.d + '~',
        nestedSdAlg: jeton({ meta: { _sd_alg: 'sha-256', note: 1 } }),
        sdAlg384: jeton({ _sd_alg: 'sha-384' }),
        disclosureNamedSd: jeton({ _sd: [dSd.dg] }) + dSd.d + '~',
        claimConflict: jeton({ role: 'user', _sd: [dRole.dg] }) + dRole.d + '~',
        protoClaim: jwtDin({ alg: 'EdDSA', typ: SJ.TYP }, JSON.parse('{"iss":"' + ISS + '","iat":' + NOW + ',"exp":' + (NOW + 1000) + ',"_sd_alg":"sha-256","__proto__":{"admin":true}}')) + '~',
        crit: jwtDin({ alg: 'EdDSA', typ: SJ.TYP, crit: ['b64'], b64: false }, corp) + '~',
        typJwt: jwtDin({ alg: 'EdDSA', typ: 'JWT' }, corp) + '~',
        algConfusion: jwtDin({ alg: 'ES256', typ: SJ.TYP }, corp) + '~',
        algNone: b64u(JSON.stringify({ alg: 'none', typ: SJ.TYP })) + '.' + b64u(JSON.stringify(corp)) + '.~',
        noExp: jeton({ exp: undefined }),
        disclosureOneElement: jeton({ _sd: [dUnu.dg] }) + dUnu.d + '~',
        disclosureNotJson: jeton({ _sd: [sha('bm90LWpzb24')] }) + 'bm90LWpzb24~',
        sdNotList: jeton({ _sd: 'x' }) } };
  },
  // an SD-JWT VC (a PID-like credential: vct urn:eudi:pid:1, a Token Status List reference) issued with AERE keys, its Status List Tokens
  // (clean, revoked, suspended, 8 bits, for another uri, expired, by a stranger, typed JWT, without iat, too short, ML-DSA-65) and the
  // hand-made siblings that break the profile (no vct, status disclosed, a malformed status, a vct#integrity that is not a string)
  sdjwtvc: async () => {
    const NOW = Math.floor(Date.now() / 1000) - 3600; const iso = (s) => new Date(s * 1000).toISOString();
    const iss = ID.generateKeys(), hol = ID.generateKeys(), strain = ID.generateKeys();
    const AUD = 'https://verifier.example', NONCE = 'n-' + crypto.randomBytes(8).toString('hex'), ISS = 'https://issuer.example', VCT = 'urn:eudi:pid:1', URI = 'https://issuer.example/status/pid/1', IDX = 5;
    const CL = { given_name: 'Ada', family_name: 'Example', birthdate: '1990-01-01', age_over_18: true, nationalities: ['RO', 'DE'], address: { locality: 'Cluj', country: 'RO' }, issuing_authority: 'Example Authority', issuing_country: 'RO' };
    // 2026-10-19 (AIP-25 C1): as in the source sdjwt, the Ed25519 half of these AERE keys is asked for explicitly where the recorded source used it
    const emite = (o = {}) => SV.issueSdJwtVc({ alg: 'EdDSA', holderAlg: 'EdDSA', classicalHalf: true, issuer: iss, holder: hol, vct: VCT, claims: CL, disclosable: ['given_name', 'family_name', 'birthdate', 'age_over_18', 'address'], arrayDisclosable: ['nationalities'], iss: ISS, iat: NOW, nbf: NOW, exp: NOW + 365 * 86400, status: { status_list: { idx: IDX, uri: URI } }, decoys: 2, ...o });
    const arata = (sd, reveal, o = {}) => SV.presentSdJwtVc({ classicalHalf: true, sdJwt: sd, reveal, holder: hol, audience: AUD, nonce: NONCE, iat: NOW, ...o });
    const lista = (statuses, bits = 1, o = {}) => SV.issueStatusListJwt({ alg: 'EdDSA', classicalHalf: true, issuer: iss, uri: URI, statuses, bits, iat: NOW, exp: NOW + 3600, ...o });
    const b64u = (x) => Buffer.from(x).toString('base64url');
    const jwtDin = (antet, corp, cheie = iss.privat.ed25519) => { const cap = b64u(JSON.stringify(antet)) + '.' + b64u(JSON.stringify(corp)); return cap + '.' + b64u(crypto.sign(null, Buffer.from(cap), cheie)); };
    const sha = (d) => crypto.createHash('sha256').update(d).digest('base64url');
    const T0 = new Array(16).fill(0), REV = T0.map((_, i) => (i === IDX ? 1 : 0)), SUS = T0.map((_, i) => (i === IDX ? 2 : 0));
    const E = emite(), M = emite({ alg: 'ML-DSA-65', holderAlg: 'ML-DSA-65' }), faraStare = SV.issueSdJwtVc({ alg: 'EdDSA', holderAlg: 'EdDSA', classicalHalf: true, issuer: iss, holder: hol, vct: VCT, claims: CL, disclosable: ['birthdate'], iss: ISS, iat: NOW, exp: NOW + 365 * 86400 });
    const reveal = ['birthdate', 'age_over_18', { element: 'RO', in: 'nationalities' }];
    const corpL = JSON.parse(Buffer.from(lista(T0).split('.')[1], 'base64url').toString('utf8'));
    const jeton = (extra, dezv = []) => jwtDin({ alg: 'EdDSA', typ: 'dc+sd-jwt' }, { vct: VCT, iss: ISS, iat: NOW, exp: NOW + 365 * 86400, _sd_alg: 'sha-256', cnf: { jwk: SJ.publicJwk(hol, 'EdDSA', { classicalHalf: true }) }, ...extra }) + '~' + dezv.map((d) => d + '~').join('');
    const dStatus = b64u(JSON.stringify(['salt-s', 'status', { status_list: { idx: 1, uri: URI } }]));
    return { now: iso(NOW + 60), audience: AUD, nonce: NONCE, issuer: ISS, vct: VCT, uri: URI, idx: IDX, issuerJwk: SJ.publicJwk(iss, 'EdDSA', { classicalHalf: true }), issuerJwkMlDsa: SJ.publicJwk(iss, 'ML-DSA-65'),
      direct: arata(E.sdJwt, reveal), directMlDsa: arata(M.sdJwt, reveal, { holderAlg: 'ML-DSA-65' }), noStatus: arata(faraStare.sdJwt, ['birthdate']),
      lists: { clean: lista(T0), revoked: lista(REV), suspended: lista(SUS, 2), eightBits: lista(T0, 8), otherUri: lista(T0, 1, { uri: URI + '-other' }), expired: lista(T0, 1, { exp: NOW + 30 }),
        stranger: SV.issueStatusListJwt({ alg: 'EdDSA', classicalHalf: true, issuer: strain, uri: URI, statuses: T0, iat: NOW }), short: SV.issueStatusListJwt({ alg: 'EdDSA', classicalHalf: true, issuer: iss, uri: URI, statuses: [0, 0, 0, 0], bits: 8, iat: NOW }),
        typJwt: jwtDin({ alg: 'EdDSA', typ: 'JWT' }, corpL), noIat: jwtDin({ alg: 'EdDSA', typ: 'statuslist+jwt' }, (({ iat, ...r }) => r)(corpL)),
        mlDsa: SV.issueStatusListJwt({ issuer: iss, alg: 'ML-DSA-65', uri: URI, statuses: T0, iat: NOW, exp: NOW + 3600 }) },
      forged: {
        noVct: arata(SJ.issueSdJwt({ alg: 'EdDSA', holderAlg: 'EdDSA', classicalHalf: true, issuer: iss, holder: hol, claims: { given_name: 'Ada' }, iss: ISS, iat: NOW, exp: NOW + 365 * 86400, typ: 'dc+sd-jwt' }).sdJwt, []),
        statusDisclosed: jeton({ _sd: [sha(dStatus)] }, [dStatus]),
        statusIdxNegative: jeton({ status: { status_list: { idx: -1, uri: URI } } }),
        statusNotObject: jeton({ status: 'revoked' }),
        vctIntegrityNumber: jeton({ 'vct#integrity': 7 }) } };
  },
  // the Travel Rule between two VASPs (2026-10-18): a registry, another registry, VASP A (pays), VASP B (receives), VASP C (another VASP)
  // and a stranger (six hybrid key pairs that exist only in this call), and two hybrid KEM key pairs (B's and C's). B's KEM pair is written
  // WHOLE, private half included, in the module's own key-file form: the beneficiary's private KEM keys are what opens a message, so a
  // vector of the artifact travel-rule-message is judged with them. They were made here for these vectors and open nothing else. The
  // exchange is made by the producers at a fixed time (bindKemKeys, acceptBeneficiary, sealMessage, openMessage, acknowledge; the VASP
  // credentials and presentations by identity.mjs); the forged siblings only a key holder can make are signed again with the published
  // formula (the purpose-separated hybrid signature over the canonical header and ciphertext), and each is checked here to be refused for
  // exactly the rule it was made for (a forgery that trips another rule first would make a vector that says the wrong thing)
  travelRule: async () => {
    const T0 = Math.floor(Date.now() / 1000) * 1000 - 3600000, zi = 86400; const at = (s) => new Date(T0 + s * 1000).toISOString(), la = (s) => new Date(T0 + s * 1000);
    const [reg, regStrain, A, B, C, strain] = Array.from({ length: 6 }, () => ID.generateKeys()); const kemB = TR.generateKemKeys(), kemC = TR.generateKemKeys();
    const LID = 'https://registry.example/vasps/status/1', NONCE = 'n-' + crypto.randomBytes(8).toString('hex'), MID = 'urn:uuid:' + crypto.randomUUID();
    const cred = (vasp, index, issuer = reg, claims = { vasp: true, name: 'Example VASP', lei: '5493001KJTIIGC8Y1R12' }) => ID.issueCredential({ issuer, holder: vasp.public, type: 'VaspCredential', claims, disclosable: [], validFrom: at(-zi), validUntil: at(365 * zi), status: { list: LID, index }, now: la(-zi) });
    const lista = ID.createStatusList({ issuer: reg, id: LID, revoked: [7, 8], validFrom: at(-3600), validUntil: at(zi), now: la(-3600) });
    const pres = (c, vasp, audience, nonce) => ID.present({ credential: c.credential, disclosures: c.disclosures, presenter: vasp, audience, nonce, now: la(0) });
    const credA = cred(A, 1), credB = cred(B, 2), credC = cred(C, 3);
    const binding = TR.bindKemKeys({ vasp: B, kem: kemB, validUntil: at(90 * zi), now: la(-600) }); const presB = pres(credB, B, A.id, NONCE);
    const acc = TR.acceptBeneficiary({ binding, presentation: presB, registries: [reg.id], originatorId: A.id, nonce: NONCE, now: la(0), statusLists: [lista] });
    if (!acc.ok) throw new Error('fresh travel rule: the beneficiary is not accepted: ' + acc.motive.join(' | '));
    const IVMS = { originator: { originatorPersons: [{ naturalPerson: { name: { nameIdentifier: [{ primaryIdentifier: 'Example', secondaryIdentifier: 'Ada' }] } } }], accountNumber: ['0x' + 'aa'.repeat(20)] },
      beneficiary: { beneficiaryPersons: [{ naturalPerson: { name: { nameIdentifier: [{ primaryIdentifier: 'Example', secondaryIdentifier: 'Dan' }] } } }], accountNumber: ['0x' + 'bb'.repeat(20)] } };
    const TRANSFER = { chainId: 2800, asset: 'AERE', amount: '1500000000000000000000', beneficiaryAddress: '0x' + 'bb'.repeat(20) };
    const presA = pres(credA, A, B.id, MID);
    const M = TR.sealMessage({ from: A, beneficiary: acc.beneficiary, ivms101: IVMS, transfer: TRANSFER, presentation: presA, messageId: MID, now: la(0) });
    const deschide = (m, o = {}) => TR.openMessage(clona(m), { me: B.id, kem: kemB, registries: [reg.id], now: la(30), statusLists: [lista], seen: new Set(), ...o });
    const opened = deschide(M); if (!opened.ok) throw new Error('fresh travel rule: the message does not open: ' + opened.motive.join(' | '));
    const receipt = TR.acknowledge({ opened, message: M, me: B, now: la(31) });
    const antet = (m) => { const { ciphertext, signature, fromPresentation, ...h } = m; return h; };
    const resemnat = (f, k = A) => { const q = clona(M); f(q); q.signature = ID.signText('travel-rule', ID.canonical({ ...antet(q), ciphertext: q.ciphertext }), k); return q; };
    const bindingDe = (k, f) => { const st = clona(binding.statement); f(st); return { statement: st, signature: ID.signText('kem-binding', ID.canonical(st), k) }; };
    const ct = Buffer.from(M.ciphertext, 'base64'); ct[5] ^= 1;
    const forged = {
      bindingExpired: TR.bindKemKeys({ vasp: B, kem: kemB, validUntil: at(-60), now: la(-600) }),
      bindingStrangerKeys: bindingDe(strain, (st) => { st.vasp.keys = strain.public; }),
      bindingKemNotKem: bindingDe(B, (st) => { st.kem = { ...st.kem, mlkem768: st.kem.x25519 }; }),
      strangerAsOriginator: resemnat((q) => { q.from.keys = strain.public; }, strain),
      forOtherVasp: resemnat((q) => { q.to.id = C.id; }),
      createdEarlier: resemnat((q) => { q.createdAt = at(-400); }),
      kemAlg: resemnat((q) => { q.kem.alg = 'x25519'; }),
      kemCiphertextCut: resemnat((q) => { q.kem.mlkemCiphertext = Buffer.from(q.kem.mlkemCiphertext, 'base64').subarray(0, 1000).toString('base64'); }),
      ciphertextByte: resemnat((q) => { q.ciphertext = ct.toString('base64'); }),
      headerAmount: resemnat((q) => { q.transfer.amount = '1'; }),
      receiptByOther: TR.acknowledge({ opened, message: M, me: C, now: la(31) }) };
    // each forgery is refused for exactly the rule it was made for, measured here with the producers' verifier
    const cere = (nume, r, reguli) => { if (r.ok || r.rules.join() !== reguli.join()) throw new Error(`fresh travel rule: ${nume} is refused for [${r.rules.join(', ')}], expected [${reguli.join(', ')}]`); };
    const accepta = (b, p = presB) => TR.acceptBeneficiary({ binding: b, presentation: p, registries: [reg.id], originatorId: A.id, nonce: NONCE, now: la(0), statusLists: [lista] });
    cere('bindingExpired', accepta(forged.bindingExpired), ['binding-window']); cere('bindingStrangerKeys', accepta(forged.bindingStrangerKeys), ['binding-id']); cere('bindingKemNotKem', accepta(forged.bindingKemNotKem), ['binding-form']);
    for (const [n, r] of [['strangerAsOriginator', ['message-id']], ['forOtherVasp', ['message-recipient']], ['createdEarlier', ['message-freshness']], ['kemAlg', ['kem-alg']], ['kemCiphertextCut', ['kem-open']], ['ciphertextByte', ['ciphertext']], ['headerAmount', ['ciphertext']]]) cere(n, deschide(forged[n]), r);
    cere('receiptByOther', TR.verifyReceipt(forged.receiptByOther, { message: M, beneficiaryId: B.id }), ['receipt-from']);
    // the KEM key files carry their private half (it is what opens a message), declared test material at the scene: the secret gate
    // (scripts/poarta-secrete.cjs) reads the AERE-SINTETIC marker on the line or the two lines above a private key in DER and reports
    // it as seen, not blocking; without the marker a PKCS8 key in a public folder is BLOCANT, as it must be
    const sintetic = (k) => ({ ...k, private: { 'AERE-SINTETIC': 'a hybrid KEM key pair (X25519 + ML-KEM-768) made at generation for these conformance vectors; test material that opens only the messages of these vectors', ...k.private } });
    return { at: at(0), now: at(30), later: at(3700), nonce: NONCE, messageId: MID, registries: [reg.id], otherRegistries: [regStrain.id], ids: { originator: A.id, beneficiary: B.id, other: C.id, stranger: strain.id },
      list: lista, kem: { beneficiary: sintetic(TR.exportKemKeys(kemB)), other: sintetic(TR.exportKemKeys(kemC)) }, binding, bindingPresentation: presB, message: M, receipt,
      presentations: {
        beneficiary: { otherAudience: pres(credB, B, C.id, NONCE), otherNonce: pres(credB, B, A.id, 'n-other'), otherVasp: pres(credC, C, A.id, NONCE), notVasp: pres(cred(B, 5, reg, { vasp: false, name: 'Not a VASP' }), B, A.id, NONCE), untrustedRegistry: pres(cred(B, 2, regStrain), B, A.id, NONCE), revoked: pres(cred(B, 8), B, A.id, NONCE) },
        originator: { otherAudience: pres(credA, A, C.id, MID), otherNonce: pres(credA, A, B.id, 'n-other'), otherVasp: pres(credC, C, B.id, MID), notVasp: pres(cred(A, 4, reg, { vasp: false, name: 'Not a VASP' }), A, B.id, MID), untrustedRegistry: pres(cred(A, 1, regStrain), A, B.id, MID), revoked: pres(cred(A, 7), A, B.id, MID) } },
      forged };
  },
  // compliance without surveillance (2026-10-18): an issuer, a holder and another issuer (three hybrid key pairs that exist only in this
  // call); a KYC credential with six disclosable claims, the issuer's status list, a verifier's policy of four rules, and the presentations
  // the holder makes at a fixed time for one verifier: enough claims, too few, a credential whose claims break every rule, a credential
  // from another issuer, a revoked one
  compliance: async () => {
    const T0 = Math.floor(Date.now() / 1000) * 1000 - 3600000, zi = 86400; const at = (s) => new Date(T0 + s * 1000).toISOString(), la = (s) => new Date(T0 + s * 1000);
    const [iss, hol, alt] = Array.from({ length: 3 }, () => ID.generateKeys());
    const AUD = 'https://exchange.example', NONCE = 'n-' + crypto.randomBytes(8).toString('hex'), LID = 'https://issuer.example/kyc/status/1';
    const CL = { name: 'Ada Example', birthdate: '1990-01-01', age_over_18: true, jurisdiction: 'RO', kyc_level: 2, kyc_provider: 'example-kyc' };
    const emite = (o = {}) => ID.issueCredential({ issuer: iss, holder: hol.public, type: 'KycCredential', claims: CL, disclosable: Object.keys(CL), validFrom: at(-zi), validUntil: at(365 * zi), status: { list: LID, index: 3 }, now: la(-zi), ...o });
    const E = emite(); const lista = ID.createStatusList({ issuer: iss, id: LID, revoked: [9], validFrom: at(-3600), validUntil: at(zi), now: la(-3600) });
    const REVEAL = ['age_over_18', 'jurisdiction', 'kyc_level', 'kyc_provider'];
    const prez = (c = E, reveal = REVEAL) => ID.present({ credential: c.credential, disclosures: c.disclosures, reveal, presenter: hol, audience: AUD, nonce: NONCE, now: la(0) });
    const policy = { id: 'exchange-onboarding-v1', trustedIssuers: [iss.id], require: [{ claim: 'age_over_18', equals: true }, { claim: 'jurisdiction', notIn: ['KP', 'IR'] }, { claim: 'kyc_level', atLeast: 2 }, { claim: 'kyc_provider', in: ['example-kyc', 'other-kyc'] }] };
    return { at: at(0), now: at(30), later: at(3700), audience: AUD, nonce: NONCE, issuerId: iss.id, otherIssuerId: alt.id, policy, policyNoStatus: { ...policy, requireStatus: false }, list: lista, direct: prez(),
      presentations: { fewerClaims: prez(E, ['age_over_18', 'jurisdiction', 'kyc_provider']),
        valuesOutsidePolicy: prez(emite({ claims: { ...CL, age_over_18: false, jurisdiction: 'KP', kyc_level: 1, kyc_provider: 'unknown-kyc' }, status: { list: LID, index: 4 } })),
        otherIssuer: prez(emite({ issuer: alt })), revoked: prez(emite({ status: { list: LID, index: 9 } })) } };
  },
  // 2026-10-18 (B8, cloud-gateway/pq-secrets): presentations that commit to the REQUEST the verifier received (OpenID4VP 1.0
  // transaction_data; the transaction_data_hashes of the SD-JWT VC Key Binding JWT). One holder, two hybrid key pairs made and discarded
  // here; the request is the digest of a get on a secret in the canonical form of the secrets service (requestHash), the other request
  // the digest of a revoke of a grant on the same secret; the same holder presents with the request and without it
  identityRequest: async () => {
    const T0 = Math.floor(Date.now() / 1000) * 1000 - 3600000, zi = 86400; const at = (s) => new Date(T0 + s * 1000).toISOString(), la = (s) => new Date(T0 + s * 1000);
    const [iss, hol] = Array.from({ length: 2 }, () => ID.generateKeys());
    const AUD = 'https://secrets.example', NONCE = 'n-' + crypto.randomBytes(8).toString('hex'), LID = 'https://issuer.example/status/2';
    const cerere = (operation, body) => sha256(Buffer.from(ID.canonical({ v: 1, kind: 'aere-secrets-request', service: AUD, operation, secret: 'db', body }), 'utf8'));
    const { credential, disclosures } = ID.issueCredential({ issuer: iss, holder: hol.public, type: 'ServiceAccess', claims: { role: 'deployer', tenant: 'example' }, disclosable: ['role', 'tenant'], validFrom: at(-zi), validUntil: at(365 * zi), status: { list: LID, index: 1 }, now: la(-zi) });
    const lista = ID.createStatusList({ issuer: iss, id: LID, validFrom: at(-3600), validUntil: at(zi), now: la(-3600) });
    const prez = (o = {}) => ID.present({ credential, disclosures, reveal: ['role', 'tenant'], presenter: hol, audience: AUD, nonce: NONCE, now: la(0), ...o });
    const REQUEST = cerere('get', {});
    return { audience: AUD, nonce: NONCE, now: at(30), trusted: [iss.id], list: lista, request: REQUEST, otherRequest: cerere('revoke', { grantId: 'deployers' }), withRequest: prez({ request: REQUEST }), withoutRequest: prez() };
  },
  // 2026-10-20 (B7, roadmap 26): the operation log of ONE machine, made by the world of the device operation component (lume-operation.mjs,
  // over that component's producers and the device identity's): a manufacturer, another manufacturer and a stranger (three hybrid key pairs)
  // and three ML-DSA-65 device keys, all made and discarded in this call. Six records at fixed times (2026-10-01, hours 0 to 5): three
  // signed by the first key, the third of them rotating to the second key, which the same manufacturer certified for the same model and
  // serial; three signed by the second key. Every record names a block; records 1 and 4 carry an anchor envelope. The blocks are synthetic
  // and the readings of blocks and anchors stand for the readings a verifier makes on a chain (the component says the same): nothing was
  // notarized and no chain was read. The forged siblings only a key holder can make are made with the producers and the published signing
  // formula (signRecord through the world's resemneaza); the vectors built from them are each checked, at derivation, against the verifier
  deviceOperation: async () => {
    const W = OPL.lume(), T0 = W.T0, H = OPL.ORA, iso = W.iso, zi = 24 * H;
    const j = W.jurnal({ ore: [0, 1, 2, 3, 4, 5], rotireLa: 2, ancoreLa: [1, 4] }); const R = j.log.records; const la = (i) => Date.parse(R[i].statement.at);
    const cheia2 = (o) => W.credential({ deviceKey: W.dev2.publicKey, status: { list: W.LID, index: 4 }, ...o });
    const credentialOtherKey = W.credential({ deviceKey: W.dev3.publicKey, status: { list: W.LID, index: 5 } });
    return { ids: { manufacturer: W.mfr.id, otherManufacturer: W.altMfr.id, key1: W.dev1.deviceId, key2: W.dev2.deviceId, key3: W.dev3.deviceId }, log: j.log,
      options: { now: iso(T0 + 6 * H), trustedManufacturers: [W.mfr.id], statusLists: [W.lista()], statusRecords: [], readings: j.readings, beacons: j.beacons, otherRecords: [] },
      empty: OP.newLog({ manufacture: W.M1 }),
      forged: {
        // records signed again by a key the log certifies
        recordKey: W.resemneaza(R[3], W.dev1, (st) => { st.deviceId = W.dev1.deviceId; }),
        recordSeq: W.resemneaza(R[3], W.dev2, (st) => { st.seq = 7; }),
        recordPrev: W.resemneaza(R[3], W.dev2, (st) => { st.prev = OP.recordHash(R[1]); }),
        recordTimeBack: W.resemneaza(R[3], W.dev2, (st) => { st.at = iso(la(2) - 60000); st.after = null; }),
        recordCounter: W.resemneaza(R[3], W.dev2, (st) => { st.counter = R[2].statement.counter - 1; }),
        keyWindowBefore: W.resemneaza(R[0], W.dev1, (st) => { st.at = iso(T0 - 31 * zi); st.after = null; }),
        // manufacture credentials of the second key (and of another key) the manufacturer signs
        credentialEnded: cheia2({ validUntil: iso(T0 + 4 * H) }), credentialLastInstant: cheia2({ validUntil: R[5].statement.at }),
        credentialOtherModel: cheia2({ model: 'AX-300' }), credentialOtherSerial: cheia2({ serial: 'SN-0002' }), credentialOtherKey,
        // the manufacturer's recall list with the first key's credential recalled, and status records
        recalledList: W.lista([3]),
        retiredAtRecord1: W.stare(W.M1, 'retired', la(1)), retiredAfterRotation: W.stare(W.M1, 'retired', la(2) + 1800000), retiredInFuture: W.stare(W.M1, 'retired', T0 + 7 * H),
        suspended: W.stare(W.M1, 'suspended', la(1)), retiredOtherDevice: W.stare(credentialOtherKey, 'retired', la(1)),
        retiredByOtherManufacturer: DV.statusRecord({ by: W.altMfr, deviceId: W.dev1.deviceId, ownership: '0x' + 'ab'.repeat(32), state: 'retired', seq: 1, validUntil: iso(la(1) + 30 * zi), now: new Date(la(1)) }),
        // records handed beside the log
        sibling3: W.resemneaza(R[3], W.dev2, (st) => { st.state = 'fault'; }), sibling1: W.resemneaza(R[1], W.dev1, (st) => { st.state = 'fault'; }),
        oldKeyAfterRotation: W.resemneaza(R[4], W.dev1, (st) => { st.deviceId = W.dev1.deviceId; }),
        strangerRecord: W.resemneaza(R[3], W.dev3, (st) => { st.deviceId = W.dev3.deviceId; }),
        beyond: OP.operationRecord({ device: W.dev2, log: j.log, state: 'operating', counter: R[5].statement.counter + 100, now: new Date(la(5) + 1800000) }),
        // an anchor envelope about record 1 whose source is another device (no key: its hash is recomputed with the published formula)
        anchorOtherSource: { ...buildProof('time', { subjectHash: OP.recordHash(R[1]), source: W.dev2.deviceId, at: R[1].statement.at, createdAt: R[1].statement.at }), notarization: { chainId: OPL.LANT, note: 'a claim written for this vector: nothing was notarized' } } } };
  },
};

// ---------- fixed inputs of the AIP-23 kinds (the inputs of the published AIP-23 kind vectors) ----------
function intrariKinds() {
  const AT = '2026-09-26T00:00:00Z'; const H = (s) => sha256(Buffer.from(s, 'utf8')); const DB = 'db-password';
  return { data: { name: 'report.csv', content: 'a,b,c', createdAt: AT }, execution: { program: 'aere-node', input: 'in', output: 'out', exitCode: 0, createdAt: AT },
    identity: { subjectId: 'agent-1', publicKey: 'PK', method: 'ml-dsa-65', createdAt: AT }, compliance: { subject: 'org-x', policy: 'pq-ready', result: 'pass', evidence: 'EV', createdAt: AT },
    runtime: { host: 'h1', artifactContent: 'BIN', attested: H('BIN'), matches: true, createdAt: AT }, location: { subject: 'srv-eu', region: 'eu-central', evidence: 'EV', createdAt: AT },
    device: { deviceId: 'dev-9', attestation: 'ATT', publicKey: 'PK', posture: 'secure-boot', createdAt: AT }, payment: { from: '0xa', to: '0xb', amount: '100', asset: 'AERE', tx: 'TX', createdAt: AT },
    ownership: { owner: '0xowner', assetId: 'nft-7', asset: 'ASSET', createdAt: AT }, time: { subject: 'SUBJ', source: 'aere-anchor', at: AT, createdAt: AT },
    block: { blockHash: '0x' + 'ab'.repeat(32), stateRoot: '0x' + 'cd'.repeat(32), anchorHeight: 20255488, certificateDigest: '0x' + 'ef'.repeat(32), createdAt: AT },
    authorization: { grantor: 'org-x', grantee: 'agent-7', scope: 'payments:send<=100', policy: 'POLICY', expiresAt: '2026-12-31T00:00:00Z', createdAt: AT },
    settlement: { chainId: 2800, txHash: '0x' + '12'.repeat(32), blockHash: '0x' + '34'.repeat(32), from: '0xa', to: '0xb', amount: '100', asset: 'AERE', instruction: 'INSTR', createdAt: AT },
    provenance: { subject: 'ARTIFACT', parents: ['SRC-1', 'SRC-2'], process: 'BUILD', actor: 'build-bot', createdAt: AT },
    // 2026-10-18 (B8, cloud-gateway/pq-secrets): the same fixed input as the published kind vector (aere-proof-protocol/genereaza-vectori-kinds.mjs)
    'secret-access': { service: 'https://secrets.example', secret: DB, version: 2, operation: 'get', verdict: 'allowed', rules: [], grant: 'deployers', holder: 'aere-id:' + '0'.repeat(40), presenter: 'aere-id:' + '1'.repeat(40), presentation: 'BINDING', policy: 'POLICY', createdAt: AT },
    // 2026-10-19 (B3, tools/agent-policy/martor-agenti.mjs): the same fixed input as the published kind vector
    'agent-witness-checkpoint': { root: '0x' + '5a'.repeat(32), previous: '0x' + '6b'.repeat(32), log: 'aere-agent-witness/28001', witness: 'aere-witness:' + '7c'.repeat(20), chainId: 28001, treeSize: 3, maxMergeDelay: 1800, createdAt: AT } };
}
/** Every AIP-23 kind, from its producer, on the fixed inputs. */
export function plicuriKinds() {
  const AT = '2026-09-26T00:00:00Z'; const INT = intrariKinds(); const out = [];
  for (const k of KINDS) { if (!INT[k]) throw new Error('proof kind ' + k + ' has no fixed input here: a new kind needs its vectors'); out.push([k, buildProof(k, INT[k])]); }
  out.push(['ai', buildProofOfAi({ model: { name: 'example-model', version: '1.0' }, prompt: 'summarize', output: 'summary', tools: ['search'], agentId: 'agent-7', createdAt: AT })]);
  const { policy, policyHash } = definePolicy({ agentId: 'agent-7', spend: { amount: '100', windowSeconds: 3600, asset: 'AERE' }, tools: ['search'], recipients: null });
  const action = { kind: 'payment', to: '0xb', amount: '50', at: 1 };
  out.push(['agent-decision', decisionEnvelope({ policyHash, action, decision: checkAction(policy, action, []), createdAt: AT })]);
  return out;
}

// ---------- the vectors ----------
function construieste() {
  if (!fs.existsSync(PROASPETE)) throw new Error('surse-proaspete.json is missing: run with --proaspat once (it reads testnet 28001)');
  const P = JSON.parse(fs.readFileSync(PROASPETE, 'utf8'));
  const E = ['envelope.form', 'envelope.integrity'];

  // (A) AIP-23 envelopes: every kind VALID; its statementHash cut short (form); one statement field changed (integrity)
  for (const [k, env] of plicuriKinds()) {
    valid(`envelope/${k}.valid`, 'envelope', `the ${k} envelope from its producer`, 'producer on fixed inputs', { envelope: env }, { exercises: E });
    invalid(`envelope/${k}.form`, `${k}: the statementHash is 63 hex digits`, `envelope/${k}.valid`, { op: 'set', path: ['envelope', 'statementHash'], value: env.statementHash.slice(0, -1) }, ['envelope.form']);
    const camp = Object.keys(env.statement).find((c) => c !== 'kind' && typeof env.statement[c] === 'string'); if (!camp) throw new Error('kind ' + k + ' has no string field to change');
    invalid(`envelope/${k}.integrity`, `${k}: statement.${camp} changed after hashing`, `envelope/${k}.valid`, { op: 'set', path: ['envelope', 'statement', camp], value: env.statement[camp] + '0' }, ['envelope.integrity']);
  }
  // files that are not envelopes at all: one base (the data envelope), the whole file replaced
  { const b = 'envelope/data.valid'; const env = V.find((x) => x.id === b).input.envelope;
    const nuPlic = (nume, titlu, v) => invalid('envelope/data.' + nume, titlu, b, { op: 'set', path: ['envelope'], value: v }, ['envelope.form']);
    nuPlic('form-null', 'the file holds the JSON value null', null); nuPlic('form-number', 'the file holds a number', 7); nuPlic('form-string', 'the file holds a string', 'x');
    nuPlic('form-true', 'the file holds true', true); nuPlic('form-list', 'the file holds a list with the envelope inside', [env]);
    const lista = '[]';
    invalid('envelope/data.form-statement-list', 'the statement is a list, with the hash of that list', b, null, ['envelope.form'], { producer: { note: 'a producer that made the statement a list and hashed it', input: { envelope: { ...clona(env), statement: [], statementHash: sha256(Buffer.from(lista, 'utf8')) } }, changed: [['envelope', 'statement'], ['envelope', 'statementHash']] } });
    invalid('envelope/data.form-not-json', 'the file is not JSON (the envelope cut short)', b, null, ['envelope.form'], { producer: { note: 'the file holds text that is not JSON: the input carries it as `raw`, the text of the file, in place of `envelope`', input: { raw: JSON.stringify(env).slice(0, 60) }, changed: [['envelope'], ['raw']] } }); }
  // a signed envelope: the tree head of an audit log, ML-DSA-65
  const b64 = P.signedHead.signature.signature;
  valid('envelope/signed-head.valid', 'envelope', 'a tree head signed with ML-DSA-65', 'producer (verify-layer tree head), key made and discarded at generation', { envelope: P.signedHead }, { exercises: [...E, 'envelope.signature'], levels: { authenticity: 'PASSED' } });
  invalid('envelope/signed-head.signature', 'the signature has one character changed', 'envelope/signed-head.valid', { op: 'set', path: ['envelope', 'signature', 'signature'], value: (b64[0] === 'A' ? 'B' : 'A') + b64.slice(1) }, ['envelope.signature']);
  invalid('envelope/signed-head.signature-classical-key', 'the signature declares ml-dsa-65 and was made with an Ed25519 key: a classical signature is not a post-quantum one because it says so', 'envelope/signed-head.valid', null, ['envelope.signature'],
    { producer: { note: 'the signer used a classical key (Ed25519, made and discarded at generation) and declared the scheme ml-dsa-65', input: { envelope: P.classicalHead }, changed: [['envelope', 'signature', 'publicKey'], ['envelope', 'signature', 'signature']] } });
  invalid('envelope/signed-head.signature-not-object', 'the signature field is a string', 'envelope/signed-head.valid', { op: 'set', path: ['envelope', 'signature'], value: 'signed' }, ['envelope.signature']);
  invalid('envelope/signed-head.signature-no-key', 'the signature carries no public key', 'envelope/signed-head.valid', { op: 'remove', path: ['envelope', 'signature', 'publicKey'] }, ['envelope.signature']);
  // notarization: a recorded envelope on 28001 (online), the same judged offline (the claim is not checked), a fresh one with a false claim
  const D = citeste(DOV.date); const F = [...E, 'envelope.finality']; const R = ['rpc-28001'];
  valid('envelope/notarized-28001.valid', 'envelope', 'a dataset commitment notarized on testnet 28001, read back under a verified post-quantum anchor', 'recorded (verifiable-data, 2026-10-02)', { envelope: D.envelope, chain: 28001 }, { exercises: F, requires: R, levels: { anchoring: 'PASSED', finality: 'PASSED' } });
  valid('envelope/notarized-claim.partial', 'envelope', 'the same envelope judged offline: the notarization it claims is not checked, so it is not VALID', 'recorded (verifiable-data, 2026-10-02)', { envelope: D.envelope, chain: 28001 }, { exercises: E, verdict: 'PARTIAL' });
  valid('envelope/fresh-28001.valid', 'envelope', 'an envelope nobody notarized, claiming nothing', 'producer, random content', { envelope: P.fresh, chain: 28001 }, { exercises: F, requires: R });
  invalid('envelope/fresh-28001.finality', 'the same envelope claims a notarization the chain does not hold', 'envelope/fresh-28001.valid', { op: 'add', path: ['envelope', 'notarization'], value: { chainId: 28001 } }, ['envelope.finality']);

  // (B) a payment under a declared policy: the recorded payment P1, then one input changed per rule
  const C = citeste(DOV.chitanta); const RK = Object.keys(HARTA).filter((r) => r.startsWith('risk.'));
  valid('payment-risk/company-p1.valid', 'payment-risk', 'the recorded payment to a company, allowed by its policy', 'recorded (payments, 2026-10-02)', { policy: C.policy, inputs: C.inputs }, { exercises: RK });
  const ref = C.policy.refusedCounterparties[0].address; const acum = C.inputs.now;
  const risc = (nume, titlu, op, r) => invalid('payment-risk/company-p1.' + nume, titlu, 'payment-risk/company-p1.valid', op, [r]);
  risc('form', 'the payer is not an address', { op: 'set', path: ['inputs', 'payer'], value: '0x1234' }, 'risk.form');
  risc('form-amount', 'the amount is zero', { op: 'set', path: ['inputs', 'amount'], value: '0' }, 'risk.form');
  risc('form-time', 'no time given', { op: 'remove', path: ['inputs', 'now'] }, 'risk.form');
  risc('form-history', 'a history entry the engine cannot count (it is refused, not left out of the window)', { op: 'set', path: ['inputs', 'history'], value: [{ at: 'yesterday', amountUsd: '0.100000' }] }, 'risk.form');
  risc('asset', 'an asset the policy does not allow', { op: 'set', path: ['inputs', 'asset'], value: 'other-token' }, 'risk.asset');
  risc('counterparty', 'the payee is a refused counterparty of the policy', { op: 'set', path: ['inputs', 'payee'], value: ref }, 'risk.counterparty');
  risc('rate', 'no USD rate declared, and the policy requires one', { op: 'remove', path: ['inputs', 'rate'] }, 'risk.rate');
  risc('rate-number', 'the USD rate given as a JSON number instead of a decimal string (refused, not rounded)', { op: 'set', path: ['inputs', 'rate', 'usdPerUnit'], value: 0.5 }, 'risk.rate');
  risc('limit', 'an amount above the per-payment limit', { op: 'set', path: ['inputs', 'amount'], value: '2400000000000000000' }, 'risk.limit');
  risc('window', 'three payments already in the window (the fourth is one too many)', { op: 'set', path: ['inputs', 'history'], value: [1, 2, 3].map((s) => ({ at: acum - 10 * s, amountUsd: '0.100000' })) }, 'risk.window');

  // (C) the receipt of that payment: as the issuer built it; with its notarization claim (offline: PARTIAL; online: VALID)
  const CK = [...Object.keys(HARTA).filter((r) => r.startsWith('receipt.')), ...E]; const claim = C.envelope.notarization; const env0 = clona(C.envelope); delete env0.notarization;
  const rb = 'payment-receipt/company-p1.valid'; const tx = P.receiptTx;
  valid(rb, 'payment-receipt', 'the recorded receipt as its issuer built it, with the policy, the inputs judged and the transaction read from the chain', 'recorded (payments, 2026-10-02); transaction read from 28001 at ' + tx.readAt, { receipt: { instruction: C.instruction, envelope: env0 }, policy: C.policy, inputs: C.inputs, tx: tx.tx, txReceipt: tx.txReceipt, chain: 28001 }, { exercises: CK });
  const chit = (nume, titlu, op, r, o) => invalid('payment-receipt/company-p1.' + nume, titlu, rb, op, r, o);
  chit('binding', 'the purpose on the instruction changed after the envelope committed to it', { op: 'set', path: ['receipt', 'instruction', 'purpose'], value: C.instruction.purpose + ' (edited)' }, ['receipt.binding']);
  chit('policy', 'a looser policy shown in place of the one under the hash (so the verdict does not reproduce either)', { op: 'set', path: ['policy', 'perPaymentMaxUsd'], value: '1000.000000' }, ['receipt.policy', 'receipt.risk']);
  chit('risk', 'other inputs shown than the ones the issuer judged', { op: 'set', path: ['inputs', 'now'], value: C.inputs.now + 1 }, ['receipt.risk']);
  chit('chain', 'the transaction on chain pays someone else', { op: 'set', path: ['tx', 'to'], value: C.policy.refusedCounterparties[0].address }, ['receipt.chain']);
  { // the amount in USD sits under the instruction hash: the issuer writes another amount and commits to it
    const r = { instruction: clona(C.instruction), envelope: clona(env0) }; r.instruction.amountUsd = '0.300000';
    r.envelope.statement.instructionHash = sha256(Buffer.from(RISC.canonical(r.instruction), 'utf8')); r.envelope.statementHash = sha256(Buffer.from(JSON.stringify(r.envelope.statement), 'utf8'));
    const b = V.find((x) => x.id === rb);
    chit('amount', 'the issuer wrote a USD amount that is not the amount at the declared rate, and committed to it', null, ['receipt.amount'], { producer: { note: 'instruction.amountUsd changed by the issuer; instructionHash and statementHash recomputed with the published formulas', input: { ...clona(b.input), receipt: r },
      changed: [['receipt', 'instruction', 'amountUsd'], ['receipt', 'envelope', 'statement', 'instructionHash'], ['receipt', 'envelope', 'statementHash']] } });
  }
  { // the risk verdict sits under the instruction hash: the issuer attaches a verdict made for ANOTHER payment and commits to it
    const b = V.find((x) => x.id === rb); const reangajeaza = (r) => { r.envelope.statement.instructionHash = sha256(Buffer.from(RISC.canonical(r.instruction), 'utf8')); r.envelope.statementHash = sha256(Buffer.from(JSON.stringify(r.envelope.statement), 'utf8')); return r; };
    const cuVerdict = (inputs) => { const v = RISC.judeca(C.policy, inputs); if (v.decision !== 'ALLOW') throw new Error('the reused verdict must be an ALLOW'); const r = { instruction: clona(C.instruction), envelope: clona(env0) };
      r.instruction.risk = { ...r.instruction.risk, policyHash: v.policyHash, inputsHash: v.inputsHash, verdictHash: v.verdictHash, decision: v.decision, unmeasured: v.unmeasured }; return { ...clona(b.input), receipt: reangajeaza(r), inputs }; };
    const H = [['receipt', 'instruction', 'risk', 'inputsHash'], ['receipt', 'instruction', 'risk', 'verdictHash'], ['receipt', 'envelope', 'statement', 'instructionHash'], ['receipt', 'envelope', 'statementHash']];
    chit('risk-other-payment', 'the issuer attached an ALLOW verdict that was made for a payment to someone else', null, ['receipt.risk'], { producer: { note: 'the risk verdict was computed for another payee; its hashes are on the instruction; instructionHash and statementHash recomputed', input: cuVerdict({ ...clona(C.inputs), payee: '0x' + '11'.repeat(20) }), changed: [['inputs', 'payee'], ...H] } });
    chit('risk-other-rate', 'the issuer attached an ALLOW verdict that was made at another USD rate than the one on the receipt', null, ['receipt.risk'], { producer: { note: 'the risk verdict was computed at another rate; its hashes are on the instruction; instructionHash and statementHash recomputed', input: cuVerdict({ ...clona(C.inputs), rate: { ...C.inputs.rate, usdPerUnit: '0.25' } }), changed: [['inputs', 'rate', 'usdPerUnit'], ...H] } }); }
  const cuClaim = { op: 'add', path: ['receipt', 'envelope', 'notarization'], value: claim };
  { const b = V.find((x) => x.id === rb); const inp = aplica(b.input, cuClaim);
    valid('payment-receipt/company-p1-claim.partial', 'payment-receipt', 'the notarized receipt judged offline: its notarization claim is not checked', 'recorded (payments, 2026-10-02)', inp, { exercises: CK, verdict: 'PARTIAL', base: rb, mutation: cuClaim });
    valid('payment-receipt/company-p1-28001.valid', 'payment-receipt', 'the notarized receipt judged with the chain: integrity, anchoring and finality in one verdict', 'recorded (payments, 2026-10-02)', inp, { exercises: [...CK, 'envelope.finality'], requires: R, levels: { anchoring: 'PASSED', finality: 'PASSED' }, base: rb, mutation: cuClaim }); }

  // (D) market timelines recorded on 28001. The public task (`spec`) stays in the input only where the replay rule is exercised:
  // each replay recomputes the task and costs seconds.
  const M = citeste(DOV.piata).scenarii; const MK = Object.keys(HARTA).filter((r) => r.startsWith('market.'));
  const tl = (s, cuSpec) => { const d = clona(M[s].date); if (!cuSpec) delete d.spec; if (d.envelope === null) delete d.envelope; return d; };
  const mv = (id, s, titlu, o = {}) => valid('market-timeline/' + id, 'market-timeline', titlu, 'recorded (market-settlement, 2026-10-02), scenario ' + s, tl(s, o.spec), { exercises: o.exercises || MK, verdict: o.verdict, requires: o.requires, levels: o.levels });
  mv('s2-slashed.valid', 'S2', 'a dispute the challenger won: the provider slashed');
  mv('s3-paid-after-dispute.valid', 'S3', 'a dispute the provider won');
  mv('s3-paid-after-dispute-replayed.valid', 'S3', 'the same timeline with the public task: the judge recomputes it and agrees with the arbiter', { spec: true });
  mv('s4-refunded-expired.valid', 'S4', 'claimed and never delivered: the escrow reclaimed after the deadline');
  mv('s5-refunded-cancelled.valid', 'S5', 'posted and cancelled: the escrow returned');
  mv('s1-paid-claim.partial', 'S1', 'accepted and paid; its execution envelope claims a notarization that an offline run does not check', { exercises: [...MK, ...E], verdict: 'PARTIAL' });
  mv('s1-paid-28001.valid', 'S1', 'the same timeline judged with the chain: the execution envelope is under a verified post-quantum anchor', { exercises: [...MK, ...F], requires: R, levels: { anchoring: 'PASSED', finality: 'PASSED' } });
  const ev = (d, n) => d.events.findIndex((e) => e.name === n); const S = (s) => V.find((x) => x.id === 'market-timeline/' + s).input;
  const piata = (nume, titlu, baza, op, r) => invalid('market-timeline/' + nume, titlu, 'market-timeline/' + baza, op, r);
  { const d = S('s2-slashed.valid'); const j = d.job;
    piata('s2.posting', 'the JobPosted event names another requester than the job', 's2-slashed.valid', { op: 'set', path: ['events', ev(d, 'JobPosted'), 'args', 'requester'], value: j.provider }, ['market.posting']);
    piata('s2.window', 'the dispute was raised after the challenge window closed', 's2-slashed.valid', { op: 'set', path: ['events', ev(d, 'JobDisputed'), 'timestamp'], value: j.submittedAt + j.challengeWindow + 5 }, ['market.window']);
    piata('s2.deadline-submitted', 'the result was submitted after the deadline', 's2-slashed.valid', { op: 'set', path: ['events', ev(d, 'ResultSubmitted'), 'timestamp'], value: j.deadline + 1 }, ['market.deadline']);
    piata('s2.arbiter', 'the dispute was resolved by an address that is not the arbiter', 's2-slashed.valid', { op: 'set', path: ['events', ev(d, 'DisputeResolved'), 'from'], value: j.requester }, ['market.arbiter']);
    piata('s2.payout', 'the slashed bond is paid to someone who is not the challenger', 's2-slashed.valid', { op: 'set', path: ['events', ev(d, 'JobSlashed'), 'args', 'challenger'], value: j.provider }, ['market.payout']);
    piata('s2.result', 'the result bytes shown do not hash to the commitment on chain', 's2-slashed.valid', { op: 'set', path: ['result'], value: d.result.slice(0, -2) + (d.result.endsWith('00') ? '01' : '00') }, ['market.result']); }
  { const d = S('s3-paid-after-dispute.valid');
    piata('s3.payout', 'the payout names someone who is not the provider', 's3-paid-after-dispute.valid', { op: 'set', path: ['events', ev(d, 'JobPaid'), 'args', 'provider'], value: d.job.requester }, ['market.payout']);
    piata('s3.arbiter-no-dispute', 'the dispute withheld from the timeline: a resolution with no dispute, and an event the job state implies is missing', 's3-paid-after-dispute.valid', { op: 'remove', path: ['events', ev(d, 'JobDisputed')] }, ['market.arbiter', 'market.complete']);
    piata('s3.replay', 'another task shown than the one the job committed to: the recomputation contradicts the arbiter', 's3-paid-after-dispute-replayed.valid', { op: 'set', path: ['spec', 'seed'], value: '0x' + 'ab'.repeat(32) }, ['market.replay']); }
  { const d = S('s4-refunded-expired.valid');
    piata('s4.deadline', 'the escrow was reclaimed as expired before the deadline', 's4-refunded-expired.valid', { op: 'set', path: ['events', ev(d, 'JobRefunded'), 'timestamp'], value: d.job.deadline - 1 }, ['market.deadline']);
    piata('s4.complete-claim', 'the claim withheld from the timeline (the job state names a provider)', 's4-refunded-expired.valid', { op: 'remove', path: ['events', ev(d, 'JobClaimed')] }, ['market.complete']);
    piata('s4.payout', 'the refund names someone who is not the requester', 's4-refunded-expired.valid', { op: 'set', path: ['events', ev(d, 'JobRefunded'), 'args', 'requester'], value: d.job.provider }, ['market.payout']); }
  { const d = S('s5-refunded-cancelled.valid');
    piata('s5.form', 'an event whose time is not a whole number of seconds', 's5-refunded-cancelled.valid', { op: 'set', path: ['events', ev(d, 'JobPosted'), 'timestamp'], value: d.events[ev(d, 'JobPosted')].timestamp + 0.5 }, ['market.form']); }
  { const d = S('s1-paid-claim.partial'); const j = d.job;
    piata('s1.window', 'a third party finalized inside the challenge window', 's1-paid-claim.partial', { op: 'set', path: ['events', ev(d, 'JobPaid'), 'timestamp'], value: j.submittedAt + 1 }, ['market.window']);
    piata('s1.complete-submission', 'the submission withheld from the timeline (the job state has a submission time)', 's1-paid-claim.partial', { op: 'remove', path: ['events', ev(d, 'ResultSubmitted')] }, ['market.complete']);
    piata('s1.deadline', 'the job was claimed after its deadline', 's1-paid-claim.partial', { op: 'set', path: ['events', ev(d, 'JobClaimed'), 'timestamp'], value: j.deadline + 1 }, ['market.deadline']);
    piata('s1.proof-late', 'the execution envelope was notarized only after the challenge window closed', 's1-paid-claim.partial', { op: 'set', path: ['envelope', 'notarization', 'firstSeen'], value: j.submittedAt + j.challengeWindow + 1 }, ['market.proof']);
    invalid('market-timeline/s1-28001.proof-claim-early', 'the envelope claims it was notarized earlier than the chain, read under the anchor, says', 'market-timeline/s1-paid-28001.valid', { op: 'set', path: ['envelope', 'notarization', 'firstSeen'], value: d.envelope.notarization.firstSeen - 600 }, ['market.proof']);
    piata('s1.proof-other-result', 'the execution envelope names another result (and so no longer hashes to its statementHash)', 's1-paid-claim.partial', { op: 'set', path: ['envelope', 'statement', 'outputHash'], value: '0x' + 'cc'.repeat(32) }, ['envelope.integrity', 'market.proof']); }

  // (F) the trust chain of an AI result (ai-trust): the bundle recorded on 28001 with its witness, and three made by one fresh agent
  { const AK = Object.keys(HARTA).filter((r) => r.startsWith('aitrust.')); const B = citeste(DOV.lantAI).bundle; const A = 'ai-trust-bundle'; const src = 'recorded (ai-trust, 2026-10-02)';
    const fara = AK.filter((r) => !['aitrust.witness-head', 'aitrust.provenance-finality'].includes(r)); const L = { authenticity: 'PASSED' };
    const bo = 'ai-trust/recorded.partial', bl = 'ai-trust/recorded-28001.valid';
    valid(bo, A, 'the recorded trust chain judged offline: every link holds, the notarized heads it brings are not read', src, { bundle: B, chain: 28001 }, { exercises: fara, verdict: 'PARTIAL', levels: L });
    valid(bl, A, 'the same trust chain with the chain: the ledger head is under a verified post-quantum anchor', src, { bundle: B, chain: 28001 }, { exercises: AK, requires: R, levels: { ...L, anchoring: 'PASSED', finality: 'PASSED' } });
    const lv = (nume, titlu, op, r, o) => invalid('ai-trust/recorded.' + nume, titlu, bo, op, r, o); const altHex = (h) => h.slice(0, -1) + (h.endsWith('0') ? '1' : '0');
    const rehash = (e) => { e.statementHash = sha256(Buffer.from(JSON.stringify(e.statement), 'utf8')); return e; }; const cu = (f) => { const b = clona(B); f(b); return { bundle: b, chain: 28001 }; };
    lv('form', 'the bundle declares another format', { op: 'set', path: ['bundle', 'format'], value: 'another-format' }, ['aitrust.form'], { levels: { authenticity: 'NOT_MEASURED' } });
    lv('identity-mismatch', 'the bundle names another agent than the key derives', { op: 'set', path: ['bundle', 'identity', 'agentId'], value: 'aere-agent:' + '11'.repeat(20) }, ['aitrust.identity-mismatch']);
    lv('identity-key', 'the public key of the identity is not a key', { op: 'set', path: ['bundle', 'identity', 'publicKeyPem'], value: 'not a key' }, ['aitrust.identity-key']);
    lv('version-attestation', 'the model attestation changed after it was hashed', { op: 'set', path: ['bundle', 'version', 'attestation', 'statement', 'artifacts', 0, 'sha256'], value: '0x' + 'ef'.repeat(32) }, ['aitrust.version-attestation']);
    lv('version-artifact-mismatch', 'the attestation covers another artifact than the weights the output names', null, ['aitrust.version-artifact-mismatch'], { producer: { note: 'the attester attested another artifact digest (statement rehashed)', input: cu((b) => { b.version.attestation.statement.artifacts[0].sha256 = '0x' + 'ab'.repeat(32); rehash(b.version.attestation); }), changed: [['bundle', 'version', 'attestation', 'statement', 'artifacts', 0, 'sha256'], ['bundle', 'version', 'attestation', 'statementHash']] } });
    lv('version-label-mismatch', 'the attestation names another model version than the output', null, ['aitrust.version-label-mismatch'], { producer: { note: 'the attester attested another version label (statement rehashed)', input: cu((b) => { b.version.attestation.statement.subject.version = String(b.version.attestation.statement.subject.version) + '-other'; rehash(b.version.attestation); }), changed: [['bundle', 'version', 'attestation', 'statement', 'subject', 'version'], ['bundle', 'version', 'attestation', 'statementHash']] } });
    lv('runtime-record', 'the runtime record is an envelope of another kind', { op: 'set', path: ['bundle', 'runtime', 'record', 'kind'], value: 'aere-proof-of-data-attestation' }, ['aitrust.runtime-record']);
    lv('runtime-artifact-mismatch', 'the host declared another artifact running', null, ['aitrust.runtime-artifact-mismatch'], { producer: { note: 'the host recorded another artifact digest (statement rehashed)', input: cu((b) => { b.runtime.record.statement.artifactSha256 = '0x' + 'cd'.repeat(32); rehash(b.runtime.record); }), changed: [['bundle', 'runtime', 'record', 'statement', 'artifactSha256'], ['bundle', 'runtime', 'record', 'statementHash']] } });
    lv('runtime-after-output', 'the runtime record is dated an hour after the output', null, ['aitrust.runtime-after-output'], { producer: { note: 'the host dated its record after the output (statement rehashed)', input: cu((b) => { b.runtime.record.statement.createdAt = new Date(Date.parse(b.provenance.proofOfAi.statement.createdAt) + 3600000).toISOString(); rehash(b.runtime.record); }), changed: [['bundle', 'runtime', 'record', 'statement', 'createdAt'], ['bundle', 'runtime', 'record', 'statementHash']] } });
    lv('audit-log-broken', 'one entry hash of the audit log changed', { op: 'set', path: ['bundle', 'runtime', 'auditLog', 0, 'hash'], value: altHex(B.runtime.auditLog[0].hash) }, ['aitrust.audit-log-broken']);
    lv('runtime-not-in-audit-log', 'an audit log that does not hold the runtime record', { op: 'set', path: ['bundle', 'runtime', 'auditLog'], value: [] }, ['aitrust.runtime-not-in-audit-log']);
    lv('audit-head', 'the attested head of the audit log changed after it was hashed', { op: 'set', path: ['bundle', 'runtime', 'head', 'statementHash'], value: altHex(B.runtime.head.statementHash) }, ['aitrust.audit-head']);
    lv('policy-hash', 'the bundle pins another policy hash than the policy it shows', { op: 'set', path: ['bundle', 'permissions', 'policyHash'], value: altHex(B.permissions.policyHash) }, ['aitrust.policy-hash']);
    lv('policy', 'the policy shown is not a policy', { op: 'set', path: ['bundle', 'permissions', 'policy'], value: 'no policy' }, ['aitrust.policy']);
    lv('ledger-invalid', 'a ledger entry changed after it was signed', { op: 'set', path: ['bundle', 'permissions', 'ledger', 'entries', 0, 'body', 'action', 'args'], value: { promptHash: '0x' + '00'.repeat(32) } }, ['aitrust.ledger-invalid']);
    lv('output-not-in-ledger', 'another output than the one the ledger entry links', null, ['aitrust.output-not-in-ledger'], { producer: { note: 'the producer of the output wrote another output digest (statement rehashed); the ledger still links the first', input: cu((b) => { b.provenance.proofOfAi.statement.outputHash = sha256(Buffer.from('another output', 'utf8')); rehash(b.provenance.proofOfAi); }), changed: [['bundle', 'provenance', 'proofOfAi', 'statement', 'outputHash'], ['bundle', 'provenance', 'proofOfAi', 'statementHash']] } });
    lv('provenance-envelope', 'the Proof of AI envelope is of another kind (and so is no longer what the ledger links)', { op: 'set', path: ['bundle', 'provenance', 'proofOfAi', 'kind'], value: 'aere-proof-of-data-attestation' }, ['aitrust.output-not-in-ledger', 'aitrust.provenance-envelope']);
    invalid('ai-trust/recorded-28001.witness-head', 'a notarized head that is not a head of this ledger', bl, { op: 'set', path: ['bundle', 'witness', 'heads', 0, 'statementHash'], value: altHex(B.witness.heads[0].statementHash) }, ['aitrust.witness-head'], { levels: { anchoring: 'FAILED', finality: 'NOT_MEASURED' } });
    invalid('ai-trust/recorded-28001.provenance-finality', 'the Proof of AI envelope claims a notarization the chain does not hold (and so is no longer what the ledger links)', bl, { op: 'add', path: ['bundle', 'provenance', 'proofOfAi', 'notarization'], value: { chainId: 28001 } }, ['aitrust.output-not-in-ledger', 'aitrust.provenance-finality'], { levels: { anchoring: 'FAILED', finality: 'PASSED' } });
    // one fresh agent, three chains: allowed (no witness at all), refused by the policy, dated apart
    const T = P.aiTrust; const fb = 'ai-trust/fresh-agent.partial'; const fsrc = 'producers (agents ledger, Proof of AI), one agent key made and discarded at generation';
    valid(fb, A, 'a trust chain with no witness: the links hold, and nobody but the agent fixed a time', fsrc, { bundle: T.allowed }, { exercises: fara, verdict: 'PARTIAL', levels: L });
    invalid('ai-trust/fresh-agent.action-refused', 'the same action under a policy that does not allow the tool: the ledger entry of the output is a refusal', fb, null, ['aitrust.action-refused'], { producer: { note: 'the owner\'s policy lists another tool; the agent recorded the action and the ledger holds the refusal', input: { bundle: T.refused }, changed: [['bundle', 'permissions']] } });
    invalid('ai-trust/fresh-agent.ledger-time-mismatch', 'the output is dated two hours before its ledger entry', fb, null, ['aitrust.ledger-time-mismatch'], { producer: { note: 'the producer dated the output two hours before the agent recorded it', input: { bundle: T.lateEntry }, changed: [['bundle', 'permissions'], ['bundle', 'provenance']] } }); }
  // (G) an audit log (verify-layer): the chain, an attested head, a signed head; inclusion and consistency against tree heads
  { const LK = Object.keys(HARTA).filter((r) => r.startsWith('auditlog.')), TK = Object.keys(HARTA).filter((r) => r.startsWith('audittree.')); const sig = ['auditlog.head-unsigned', 'auditlog.head-scheme', 'auditlog.head-key', 'auditlog.head-signature', 'auditlog.head-signer'];
    const lant = LK.filter((r) => !r.includes('.head-')), cuCap = LK.filter((r) => !sig.includes(r)); const log = jurnalAudit(), patru = log.slice(0, 4), cap4 = capAudit(log, 4); const AH = P.auditHead;
    const altHex = (h) => h.slice(0, -1) + (h.endsWith('0') ? '1' : '0'); const src = 'producers (verify-layer log and tree) on the fixed inputs';
    const NA = { integrity: 'NOT_MEASURED', authenticity: 'FAILED' };
    valid('audit-log/six-entries.valid', 'audit-log', 'a log of six entries, its hash chain intact', src, { log }, { exercises: lant });
    const lg = (nume, titlu, op, r) => invalid('audit-log/six-entries.' + nume, titlu, 'audit-log/six-entries.valid', op, [r]);
    lg('entry', 'an entry of the log is not a log entry', { op: 'set', path: ['log', 1], value: 'not an entry' }, 'auditlog.entry');
    lg('seq', 'an entry carries another sequence number', { op: 'set', path: ['log', 1, 'seq'], value: 5 }, 'auditlog.seq');
    lg('chain', 'an entry does not link the one before it', { op: 'set', path: ['log', 2, 'prev'], value: altHex(log[2].prev) }, 'auditlog.chain');
    lg('hash', 'the hash of the last entry is not the hash of its content', { op: 'set', path: ['log', 5, 'hash'], value: altHex(log[5].hash) }, 'auditlog.hash');
    const bh = 'audit-log/head-at-four.valid';
    valid(bh, 'audit-log', 'four entries and the attested head that covers them', src, { log: patru, head: cap4 }, { exercises: cuCap });
    const hd = (nume, titlu, op, r, o) => invalid('audit-log/head-at-four.' + nume, titlu, bh, op, [r], o);
    hd('head-form', 'the head is an attestation of another kind', { op: 'set', path: ['head', 'kind'], value: 'aere-proof-of-data-attestation' }, 'auditlog.head-form');
    hd('head-hash', 'the head changed after it was hashed', { op: 'set', path: ['head', 'statementHash'], value: altHex(cap4.statementHash) }, 'auditlog.head-hash');
    hd('head-short', 'the last attested entry removed from the log', { op: 'remove', path: ['log', 3] }, 'auditlog.head-short');
    { const rescris = jurnalAudit((seq, proof) => { if (seq === 1) { proof.statement.createdAt = '2026-09-27T00:00:00Z'; proof.statementHash = sha256(Buffer.from(JSON.stringify(proof.statement), 'utf8')); } }).slice(0, 4);
      hd('head-rewritten', 'the host rewrote an entry before the attested point and chained the log again', null, 'auditlog.head-rewritten', { producer: { note: 'entry 1 rewritten (another envelope), every later entry re-chained; the head is the one attested before', input: { log: rescris, head: cap4 }, changed: [['log', 1], ['log', 2], ['log', 3]] } }); }
    const bs = 'audit-log/signed-head.valid'; const b64 = AH.signed.signature.signature;
    valid(bs, 'audit-log', 'the same log against its head signed by the operator (ML-DSA-65), with the signer expected', src + '; operator key made and discarded at generation', { log: patru, head: AH.signed, signer: AH.signerPem }, { exercises: LK, levels: { authenticity: 'PASSED' } });
    const sg = (nume, titlu, op, r, o = {}) => invalid('audit-log/signed-head.' + nume, titlu, bs, op, [r], { levels: NA, ...o });
    sg('head-unsigned', 'the signature taken off a head whose signer is required', { op: 'remove', path: ['head', 'signature'] }, 'auditlog.head-unsigned');
    sg('head-scheme', 'the head signature declares another scheme', { op: 'set', path: ['head', 'signature', 'scheme'], value: 'ed25519' }, 'auditlog.head-scheme');
    sg('head-scheme-classical-key', 'the head is signed with an Ed25519 key that declares ml-dsa-65', null, 'auditlog.head-scheme', { producer: { note: 'the signer used a classical key (made and discarded at generation) and declared the scheme ml-dsa-65', input: { log: patru, head: AH.classical, signer: AH.signerPem }, changed: [['head', 'signature', 'publicKey'], ['head', 'signature', 'signature']] } });
    sg('head-key', 'the public key of the head signature is not a key', { op: 'set', path: ['head', 'signature', 'publicKey'], value: 'AAAA' }, 'auditlog.head-key');
    sg('head-signature', 'the head signature has one character changed', { op: 'set', path: ['head', 'signature', 'signature'], value: (b64[0] === 'A' ? 'B' : 'A') + b64.slice(1) }, 'auditlog.head-signature');
    sg('head-signer', 'the head is signed, by another key than the signer expected', { op: 'set', path: ['signer'], value: AH.otherSignerPem }, 'auditlog.head-signer');
    // the same signed head with NO signer expected (2026-10-05): the scheme rule is then all that stands between a classical key and acceptance
    const bn = 'audit-log/signed-head-any-signer.valid';
    valid(bn, 'audit-log', 'the same log against its signed head, with no signer expected: the head must still be signed with a key of the scheme it declares', src + '; operator key made and discarded at generation', { log: patru, head: AH.signed }, { exercises: LK, levels: { authenticity: 'PASSED' } });
    invalid('audit-log/signed-head-any-signer.head-scheme-classical-key', 'the head is signed with an Ed25519 key that declares ml-dsa-65, and no signer is expected: without the scheme rule this head is accepted', bn, null, ['auditlog.head-scheme'],
      { levels: NA, producer: { note: 'the signer used a classical key (made and discarded at generation) and declared the scheme ml-dsa-65', input: { log: patru, head: AH.classical }, changed: [['head', 'signature', 'publicKey'], ['head', 'signature', 'signature']] } });
    // the tree: inclusion of entry 2 under the head of six, consistency from the head of four to the head of six
    const t6 = capDeArbore(log, { host: 'conformance', createdAt: '2026-10-03T00:00:00Z' }), t4 = capDeArbore(patru, { host: 'conformance', createdAt: '2026-10-03T00:00:00Z' }); const inc = dovadaIncludere(log, 2);
    const bi = 'audit-inclusion/entry-2.valid'; const INC = TK.filter((r) => !r.includes('consistency'));
    valid(bi, 'audit-inclusion', 'entry 2 proven in the tree of six entries, against its head', src, { proof: inc, head: t6 }, { exercises: INC });
    const ic = (nume, titlu, op, r, o) => invalid('audit-inclusion/entry-2.' + nume, titlu, bi, op, [r], o);
    ic('proof-form', 'the proof declares another kind', { op: 'set', path: ['proof', 'kind'], value: 'another-proof' }, 'audittree.proof-form');
    ic('inclusion-index', 'the proof is for another index than the entry shown', { op: 'set', path: ['proof', 'index'], value: 3 }, 'audittree.inclusion-index');
    ic('inclusion-entry', 'the entry shown changed after it was hashed', { op: 'set', path: ['proof', 'entry', 'prev'], value: altHex(inc.entry.prev) }, 'audittree.inclusion-entry');
    ic('inclusion-leaf', 'the leaf is not the leaf of the entry shown', { op: 'set', path: ['proof', 'leafHash'], value: altHex(inc.leafHash) }, 'audittree.inclusion-leaf');
    ic('inclusion-path', 'one hash of the path changed', { op: 'set', path: ['proof', 'path', 0], value: altHex(inc.path[0]) }, 'audittree.inclusion-path');
    ic('inclusion-head', 'the head given is the head of another tree', { op: 'set', path: ['head'], value: t4 }, 'audittree.inclusion-head');
    ic('head-form', 'the tree head is an attestation of another kind', { op: 'set', path: ['head', 'kind'], value: 'aere-audit-head-attestation' }, 'audittree.head-form');
    ic('head-hash', 'the tree head changed after it was hashed', { op: 'set', path: ['head', 'statementHash'], value: altHex(t6.statementHash) }, 'audittree.head-hash');
    { const stricat = jurnalAudit((seq, proof) => { if (seq === 2) proof.statementHash = altHex(proof.statementHash); });
      ic('inclusion-envelope', 'the host logged an envelope that does not hash to its statementHash: the entry is in the tree, and it is not an envelope', null, 'audittree.inclusion-envelope', { producer: { note: 'the host wrote a broken envelope into entry 2 and chained the log over it', input: { proof: dovadaIncludere(stricat, 2), head: capDeArbore(stricat, { host: 'conformance', createdAt: '2026-10-03T00:00:00Z' }) }, changed: [['proof'], ['head']] } }); }
    const cons = dovadaConsistenta(log, 4); const bc = 'audit-consistency/four-to-six.valid';
    valid(bc, 'audit-consistency', 'the tree of six entries extends the tree of four', src, { proof: cons, older: t4, newer: t6 }, { exercises: TK.filter((r) => !r.includes('inclusion')) });
    const co = (nume, titlu, op, r) => invalid('audit-consistency/four-to-six.' + nume, titlu, bc, op, [r]);
    co('consistency-start', 'the proof starts at another root than the old head', { op: 'set', path: ['proof', 'firstRoot'], value: altHex(cons.firstRoot) }, 'audittree.consistency-start');
    co('consistency-end', 'the proof ends at another root than the new head', { op: 'set', path: ['proof', 'secondRoot'], value: altHex(cons.secondRoot) }, 'audittree.consistency-end');
    co('consistency', 'one hash of the consistency path changed', { op: 'set', path: ['proof', 'path', 0], value: altHex(cons.path[0]) }, 'audittree.consistency'); }
  // (H) an agent's signed ledger (agents): four entries of one fresh agent, verified as a stranger would
  { const GK = Object.keys(HARTA).filter((r) => r.startsWith('agents.')); const G = P.agentLedger; const bg = 'agent-ledger/four-entries.valid'; const L0 = G.ledger;
    const altHex = (h) => h.slice(0, -1) + (h.endsWith('0') ? '1' : '0'); const NA = { integrity: 'NOT_MEASURED', authenticity: 'FAILED' }, NI = { authenticity: 'NOT_MEASURED' };
    valid(bg, 'agent-ledger', 'the ledger of an agent: a tool call, a payment, a payment refused above the limit, a tool call', 'producer (agents ledger), one agent key made and discarded at generation', { ledger: L0, policy: G.policy }, { exercises: GK, levels: { authenticity: 'PASSED' } });
    const ag = (nume, titlu, op, r, o = {}) => invalid('agent-ledger/four-entries.' + nume, titlu, bg, op, [r], { levels: ['agents.key', 'agents.identity', 'agents.signature'].includes(r) ? NA : NI, ...o });
    ag('ledger-form', 'the entries are not a list', { op: 'set', path: ['ledger', 'entries'], value: 'none' }, 'agents.ledger-form');
    ag('policy', 'the verifier pins another policy hash than the policy given', { op: 'add', path: ['policyHash'], value: '0x' + 'ab'.repeat(32) }, 'agents.policy');
    ag('other-policy', 'the ledger names another policy', { op: 'set', path: ['ledger', 'policyHash'], value: altHex(L0.policyHash) }, 'agents.other-policy');
    ag('session', 'the session is not the one derived from the agent and the policy', { op: 'set', path: ['ledger', 'session'], value: altHex(L0.session) }, 'agents.session');
    ag('key', 'the public key is not a key', { op: 'set', path: ['ledger', 'publicKeyPem'], value: 'not a key' }, 'agents.key');
    ag('key-classical', 'a ledger whose agent identity is an Ed25519 key: the id is derived from it and every entry is signed by it', null, 'agents.key', { producer: { note: 'the agent\'s identity key is a classical key (made and discarded at generation)', input: { ledger: G.classical.ledger, policy: G.classical.policy }, changed: [['ledger'], ['policy']] } });
    { const x = 'aere-agent:' + '11'.repeat(20); ag('identity', 'the ledger names an agent id that its key does not derive (with the session of that id)', null, 'agents.identity', { producer: { note: 'the ledger claims another agent id, and the session derived from it', input: { ledger: { ...clona(L0), agentId: x, session: sessionId(x, L0.policyHash) }, policy: G.policy }, changed: [['ledger', 'agentId'], ['ledger', 'session']] } }); }
    ag('anchor', 'an anchor that names no entry of this ledger', { op: 'add', path: ['anchors'], value: [{ seq: 99, hash: L0.entries[0].hash, at: G.t0 }] }, 'agents.anchor');
    ag('seq', 'an entry carries another sequence number', { op: 'set', path: ['ledger', 'entries', 1, 'seq'], value: 5 }, 'agents.seq');
    ag('chain', 'an entry does not link the one before it', { op: 'set', path: ['ledger', 'entries', 1, 'prev'], value: altHex(L0.entries[1].prev) }, 'agents.chain');
    ag('body', 'the body of an entry names another session than its ledger', { op: 'set', path: ['ledger', 'entries', 1, 'body', 'session'], value: altHex(L0.session) }, 'agents.body');
    ag('signature', 'the signature of an entry has one character changed', { op: 'set', path: ['ledger', 'entries', 1, 'signature'], value: (L0.entries[1].signature[0] === 'A' ? 'B' : 'A') + L0.entries[1].signature.slice(1) }, 'agents.signature');
    ag('hash', 'the hash of the last entry does not reproduce', { op: 'set', path: ['ledger', 'entries', 3, 'hash'], value: altHex(L0.entries[3].hash) }, 'agents.hash');
    ag('time', 'the verifier\'s clock is before the entries: they are from its future', { op: 'add', path: ['maxTime'], value: G.t0 - 1000 }, 'agents.time');
    const al4 = (nume, titlu, l, r, nota) => ag(nume, titlu, null, r, { producer: { note: nota, input: { ledger: l, policy: G.policy }, changed: [['ledger', 'entries', 3]] } });
    al4('approvals', 'the fourth entry carries an empty approvals list', G.approvalsEmpty, 'agents.approvals', 'the agent signed an entry with an approvals field that is an empty list');
    al4('decision', 'the fourth entry writes a refusal for a payment the policy allows', G.falseDecision, 'agents.decision', 'the agent signed an entry whose decision is not the one the policy gives');
    al4('revocation', 'the fourth entry is a revocation entry that carries no revocation', G.revocationWithout, 'agents.revocation', 'the agent signed a revocation entry without the owner\'s revocation'); }
  // (I) a presentation of a post-quantum credential (identity): judged with what the verifier brings (audience, nonce, clock, trusted
  // issuers, status lists, revocations). One credential, shown by its holder and by a session key at the end of a delegation chain
  { const IK = Object.keys(HARTA).filter((r) => r.startsWith('identity.')); const X = P.identity; const A = 'identity-presentation'; const F = X.forged;
    const intrare = (prez, o = {}) => ({ presentation: prez, audience: X.audience, nonce: X.nonce, now: X.now, trustedIssuers: X.trusted, statusLists: [X.lists.clean], ...o });
    const AP = { authenticity: 'PASSED' }, OPRIT = { authenticity: 'NOT_MEASURED' }, NI = { integrity: 'NOT_MEASURED' }; const schimba = (c) => (c[0] === 'A' ? 'B' : 'A') + c.slice(1);
    const src = 'producers (identity: issueCredential, createStatusList, delegate, present), six hybrid key pairs made and discarded at generation';
    const bd = 'identity-presentation/direct.valid', bl = 'identity-presentation/delegated.valid';
    valid(bd, A, 'a holder shows two of three disclosable claims to a verifier that brings its audience, its nonce, its clock, the issuer it trusts and the issuer\'s current status list', src, intrare(X.direct), { exercises: IK, levels: AP });
    valid(bl, A, 'the same credential shown by a session key: the holder delegated to a phone, the phone to the session key for ten minutes and one claim', src, intrare(X.delegated), { exercises: IK, levels: AP });
    // what the verifier did not bring: nothing fails, and the verdict is not VALID
    const fara = (nume, titlu, baza, op, levels) => valid('identity-presentation/' + nume, A, titlu, src, aplica(V.find((x) => x.id === baza).input, op), { exercises: IK, verdict: 'PARTIAL', levels: { ...AP, ...levels }, base: baza, mutation: op });
    fara('direct.no-audience.partial', 'the verifier gives no audience: a presentation made for another verifier would be accepted, so this one is not VALID', bd, { op: 'remove', path: ['audience'] }, NI);
    fara('direct.no-nonce.partial', 'the verifier gives no nonce: an old presentation could be replayed', bd, { op: 'remove', path: ['nonce'] }, NI);
    fara('direct.no-trusted-issuers.partial', 'the verifier names no issuer it trusts: anyone can issue a credential with their own keys', bd, { op: 'remove', path: ['trustedIssuers'] }, { authenticity: 'NOT_MEASURED' });
    fara('direct.no-status-list.partial', 'the credential names a status list and the verifier was not handed it: a revocation cannot be seen', bd, { op: 'remove', path: ['statusLists'] }, NI);
    fara('direct.status-list-other-issuer.partial', 'the list handed has the right id and another issuer\'s signature (and revokes): ignored, the status is not read', bd, { op: 'set', path: ['statusLists', 0], value: X.lists.otherIssuer }, NI);
    fara('direct.status-list-expired.partial', 'the issuer\'s list handed is no longer valid on the verifier\'s clock: the status is not read', bd, { op: 'set', path: ['statusLists', 0], value: X.lists.expired }, NI);
    // revocations that do not take effect leave the delegated presentation VALID
    const ramane = (nume, titlu, rev) => { const op = { op: 'add', path: ['revocations'], value: [rev] }; valid('identity-presentation/' + nume, A, titlu, src, aplica(V.find((x) => x.id === bl).input, op), { exercises: IK, levels: AP, base: bl, mutation: op }); };
    ramane('delegated.revocation-by-stranger.valid', 'a revocation of the first link signed by a stranger is ignored', X.revocations.byStranger);
    ramane('delegated.revocation-in-the-future.valid', 'a revocation by the holder dated a day ahead has not taken effect on the verifier\'s clock', X.revocations.inTheFuture);
    // one operation on the direct presentation
    const d = (nume, titlu, op, r, o = {}) => invalid('identity-presentation/direct.' + nume, titlu, bd, op, r, o); const sg = X.direct.signature;
    d('form', 'the file is of another kind', { op: 'set', path: ['presentation', 'kind'], value: 'aere-credential' }, ['identity.form'], { levels: OPRIT });
    d('form-null', 'the presentation is the JSON value null', { op: 'set', path: ['presentation'], value: null }, ['identity.form'], { levels: OPRIT });
    d('form-credential', 'the credential inside is of another kind', { op: 'set', path: ['presentation', 'credential', 'statement', 'kind'], value: 'aere-status-list' }, ['identity.form'], { levels: OPRIT });
    d('form-binding', 'the binding is of another kind', { op: 'set', path: ['presentation', 'binding', 'kind'], value: 'aere-delegation' }, ['identity.form'], { levels: OPRIT });
    d('issuer-trusted', 'the verifier trusts another issuer', { op: 'set', path: ['trustedIssuers'], value: [X.strangerId] }, ['identity.issuer-trusted']);
    d('credential-revoked', 'the issuer\'s current status list has the bit of this credential set', { op: 'set', path: ['statusLists', 0], value: X.lists.revoked }, ['identity.credential-revoked']);
    d('credential-revoked-second-list', 'two current lists of the issuer, one of them revokes: a revocation is not lifted by another list', { op: 'add', path: ['statusLists', 1], value: X.lists.revoked }, ['identity.credential-revoked']);
    d('status-list', 'the issuer signed a status list that does not decompress', { op: 'set', path: ['statusLists', 0], value: X.lists.unreadable }, ['identity.status-list']);
    d('status-list-index', 'the issuer\'s list is shorter than the index the credential names', { op: 'set', path: ['statusLists', 0], value: X.lists.short }, ['identity.status-list']);
    d('binding-disclosures-removed', 'a disclosure taken out after the presenter signed', { op: 'remove', path: ['presentation', 'disclosures', 0] }, ['identity.binding-disclosures']);
    d('binding-disclosures-added', 'a disclosure the issuer signed, added after the presenter signed (the holder did not choose to show it)', { op: 'add', path: ['presentation', 'disclosures', 2], value: X.undisclosed }, ['identity.binding-disclosures']);
    d('presentation-signature', 'the ML-DSA-65 half of the presenter\'s signature has one character changed', { op: 'set', path: ['presentation', 'signature', 'mldsa65'], value: schimba(sg.mldsa65) }, ['identity.presentation-signature']);
    d('presentation-signature-ed25519', 'the Ed25519 half of the presenter\'s signature has one character changed', { op: 'set', path: ['presentation', 'signature', 'ed25519'], value: schimba(sg.ed25519) }, ['identity.presentation-signature']);
    d('presentation-signature-no-ml-dsa', 'the ML-DSA-65 half of the presenter\'s signature removed: the classical half alone is not a signature here', { op: 'remove', path: ['presentation', 'signature', 'mldsa65'] }, ['identity.presentation-signature']);
    d('presentation-signature-alg', 'the signature declares ed25519 alone', { op: 'set', path: ['presentation', 'signature', 'alg'], value: 'ed25519' }, ['identity.presentation-signature']);
    d('audience', 'the presentation was made for this verifier and is shown to another', { op: 'set', path: ['audience'], value: 'https://another-verifier.example' }, ['identity.audience']);
    d('nonce', 'the verifier gave another nonce (a replay)', { op: 'set', path: ['nonce'], value: 'n-another' }, ['identity.nonce']);
    d('freshness', 'the verifier\'s clock is an hour after the presentation was made', { op: 'set', path: ['now'], value: X.later }, ['identity.freshness']);
    d('clock-years-later', 'the verifier\'s clock is years later: the credential has expired and the presentation is old', { op: 'set', path: ['now'], value: X.muchLater }, ['identity.credential-window', 'identity.freshness']);
    // one change at a producer: only who holds the key can make these
    const p = (baza) => (nume, titlu, prez, r, nota, o = {}) => invalid(`${baza.replace(/\.valid$/, '')}.${nume}`, titlu, baza, null, r, { levels: o.levels, producer: { note: nota, input: intrare(prez, o.input || {}), changed: [['presentation'], ...(o.changed || [])] } });
    const pd = p(bd), pl = p(bl);
    pd('issuer-id-impostor', 'an impostor issues the credential with its own keys under the id of the issuer the verifier trusts', F.issuerImpostor, ['identity.issuer-id'], 'another issuer wrote the trusted issuer\'s id beside its own keys and signed with them (this credential names no status list)');
    pd('issuer-classical-key', 'the issuer\'s "ML-DSA-65" key is an Ed25519 key, the id is the hash of those keys and both halves of the signature are Ed25519: a classical key is not a post-quantum one because of the field it sits in', F.issuerClassicalKey.presentation, ['identity.credential-signature', 'identity.issuer-id'],
      'an issuer with two Ed25519 keys (made and discarded at generation) put the second in the mldsa65 field, derived its id with the published formula and signed with both', { input: { trustedIssuers: [F.issuerClassicalKey.issuerId] }, changed: [['trustedIssuers']] });
    pd('holder-id', 'the credential and the presenter name a holder id that the holder keys do not derive', F.holderId, ['identity.holder-id'], 'the issuer signed another holder id beside the holder\'s keys, and the holder presented under that id');
    pd('credential-signature', 'the ML-DSA-65 half of the issuer\'s signature has one character changed, and the holder presents the credential so', F.credentialSignatureMlDsa, ['identity.credential-signature'], 'the holder presented a credential whose issuer signature was changed (ML-DSA-65 half)');
    pd('credential-signature-ed25519', 'the Ed25519 half of the issuer\'s signature has one character changed', F.credentialSignatureEd25519, ['identity.credential-signature'], 'the holder presented a credential whose issuer signature was changed (Ed25519 half)');
    pd('credential-signature-claim-edited', 'the holder edited a plain claim of the credential and presents it', F.claimEdited, ['identity.credential-signature'], 'the holder changed the plain claim employer after issuance and signed a presentation of the changed credential');
    pd('credential-window-expired', 'the credential expired the day before', F.expired, ['identity.credential-window'], 'the issuer issued the same claims valid until the day before the presentation');
    pd('credential-window-not-yet', 'the credential is valid only from the next day', F.notYetValid, ['identity.credential-window'], 'the issuer issued the same claims valid from the day after the presentation');
    pd('sd-distinct', 'the issuer signed the same digest twice', F.sdTwice, ['identity.sd-distinct'], 'the issuer signed a credential whose sd list repeats a digest');
    pd('disclosure-readable', 'a disclosure with a salt of eight bytes among those shown', F.disclosureShortSalt, ['identity.disclosure-readable'], 'the holder added a disclosure with an eight-byte salt and signed for the list');
    pd('disclosure-signed', 'a disclosure the holder made up (age_over_21), signed for by the holder and not by the issuer', F.disclosureFabricated, ['identity.disclosure-signed'], 'the holder added a disclosure whose digest the issuer never signed and signed for the list');
    pd('disclosure-once', 'the same disclosure shown twice', F.disclosureTwice, ['identity.disclosure-once'], 'the holder listed one disclosure twice and signed for the list');
    pd('disclosure-plain', 'the issuer signed a disclosure for a claim the credential also has in the clear, with another value', F.disclosureOverPlain, ['identity.disclosure-plain'], 'the issuer added to sd the digest of a disclosure named like the plain claim employer; the holder shows it');
    pd('claim-name', 'the issuer signed a plain claim whose name is not allowed', F.claimName, ['identity.claim-name'], 'the issuer signed a credential with a plain claim named "bad name"');
    pd('binding-credential', 'the presenter signed for another credential than the one shown', F.otherCredential, ['identity.binding-credential'], 'the holder signed a binding that names the hash of another credential');
    pd('presenter', 'a stranger presents the holder\'s credential with the holder\'s disclosures, signed with the stranger\'s keys', F.stranger, ['identity.presenter'], 'someone who is not the holder made and signed the presentation');
    pd('unreadable', 'the presenter signed a binding whose time is not a time', F.createdAt, ['identity.unreadable'], 'the holder signed a binding with createdAt "yesterday"', { levels: OPRIT });
    // the delegated presentation: one operation
    const l = (nume, titlu, op, r, o = {}) => invalid('identity-presentation/delegated.' + nume, titlu, bl, op, r, o);
    l('delegation-revoked', 'the holder revoked the first link before the presentation', { op: 'add', path: ['revocations'], value: [X.revocations.byHolder] }, ['identity.delegation-revoked']);
    l('delegation-revoked-by-giver', 'the phone revoked the link it gave to the session key', { op: 'add', path: ['revocations'], value: [X.revocations.byGiver] }, ['identity.delegation-revoked']);
    l('chain-cut', 'the last link taken out after the session key signed: the chain is not the one signed, and the presenter is not its last delegate', { op: 'remove', path: ['presentation', 'delegations', 1] }, ['identity.binding-delegations', 'identity.presenter']);
    // the delegated presentation: one change at a producer
    pl('binding-delegations', 'the session key signed for no chain and shows one', F.chainUnsigned, ['identity.binding-delegations'], 'the delegate signed a binding with an empty delegation list and attached the chain');
    pl('chain-length', 'a chain of nine links', F.chainNine, ['identity.chain-length'], 'the holder, the phone and the session key delegated to one another nine times', { levels: OPRIT });
    pl('delegation-form', 'the only link is of another kind, signed so by the holder', F.linkForm, ['identity.delegation-form'], 'the holder signed a link of kind aere-delegation-v0 to the phone, and the phone presents', { levels: OPRIT });
    pl('delegation-ids', 'the link and the presenter name a delegate id that the delegate keys do not derive', F.linkIds, ['identity.delegation-ids'], 'the holder signed another delegate id beside the phone\'s keys, and the phone presented under that id');
    pl('delegation-from', 'a stranger delegates the holder\'s credential to the phone', F.linkFromStranger, ['identity.delegation-from'], 'someone who is not the holder gave the first link');
    pl('delegation-parent', 'the second link names no parent', F.linkNoParent, ['identity.delegation-parent'], 'the phone gave the session key a link that does not name the link it comes from');
    pl('delegation-signature', 'the ML-DSA-65 half of the link\'s signature has one character changed, and the phone presents the chain so', F.linkSignature, ['identity.delegation-signature'], 'the phone presented a link whose signature was changed (ML-DSA-65 half)');
    pl('delegation-scope-field', 'the scope of the link has a field the verifier does not know', F.linkScopeUnknownField, ['identity.delegation-scope'], 'the holder signed a link whose scope carries an extra field');
    pl('delegation-scope-unsorted', 'the scope of the link is not in its normal form', F.linkScopeUnsorted, ['identity.delegation-scope'], 'the holder signed a link whose claims are not sorted');
    pl('delegation-window', 'the link expired an hour before the presentation', F.linkExpired, ['identity.delegation-window'], 'the holder gave a link valid from two hours to one hour before');
    pl('delegation-depth-zero', 'the first link allows no further delegation and the phone delegated anyway', F.linkDepthZero, ['identity.delegation-depth', 'identity.delegation-narrows'], 'the holder gave the phone a link of depth 0; the phone signed a second link under it');
    pl('delegation-depth-negative', 'the second link is given a negative depth, so that it "narrows" a first link of depth 0', F.linkDepthNegative, ['identity.delegation-depth'], 'the holder gave the phone a link of depth 0; the phone signed a second link of depth -1 under it');
    pl('delegation-narrows', 'the phone widens the claims the holder allowed it', F.linkWidens, ['identity.delegation-narrows'], 'the phone signed a second link whose claims are "*"');
    pl('delegation-credential', 'the link is for another credential', F.linkOtherCredential, ['identity.delegation-credential'], 'the holder gave a link scoped to another credential id');
    pl('delegation-claims', 'the phone shows a claim outside the scope of its link', F.linkOtherClaims, ['identity.delegation-claims'], 'the holder gave a link for one claim; the phone disclosed two');
    pl('delegation-audience', 'the link is for another verifier', F.linkOtherAudience, ['identity.delegation-audience'], 'the holder gave a link scoped to another audience'); }
  // (I2) 2026-10-18 (B8): the presentation commits to the request the verifier received. A verifier that gives the digest of its request
  // requires exactly that digest in the signed binding; one that gives none leaves it unjudged (PARTIAL), like the audience and the nonce
  { const IK = Object.keys(HARTA).filter((r) => r.startsWith('identity.')); const X = P.identityRequest; const A = 'identity-presentation';
    const intrare = (prez, o = {}) => ({ presentation: prez, audience: X.audience, nonce: X.nonce, now: X.now, trustedIssuers: X.trusted, statusLists: [X.list], request: X.request, ...o });
    const src = 'producers (identity: issueCredential, createStatusList, present with a request), two hybrid key pairs made and discarded at generation';
    const AP = { authenticity: 'PASSED' }; const b = 'identity-presentation/request.valid';
    valid(b, A, 'a holder presents for one request (the digest of a get on a secret); the verifier gives the digest of the request it received, and the signed binding carries it', src, intrare(X.withRequest), { exercises: IK, levels: AP });
    const fara = { op: 'remove', path: ['request'] };
    valid('identity-presentation/request.no-request.partial', A, 'the verifier gives no request: what the presentation was signed for is not judged, so it is not VALID', src, aplica(intrare(X.withRequest), fara), { exercises: IK, verdict: 'PARTIAL', levels: { ...AP, integrity: 'NOT_MEASURED' }, base: b, mutation: fara });
    invalid('identity-presentation/request.other-request', 'the presentation was signed for a get and is handed over for a revoke of a grant (another request digest)', b, { op: 'set', path: ['request'], value: X.otherRequest }, ['identity.request']);
    invalid('identity-presentation/request.presentation-without-request', 'the same holder presented without a request (the form made before the field existed), to a verifier that requires one', b, null, ['identity.request'],
      { producer: { note: 'the holder signed a binding that carries no request', input: intrare(X.withoutRequest), changed: [['presentation']] } }); }
  // (J) a device bundle (device identity): the manufacturer's credential for the device key, a firmware release, the ownership chain,
  // the owner's authorization, the device's fresh attestation, judged with what the verifier brings (clock, nonce, audience, trusted
  // manufacturers, the recall list, the firmware policy, the status records, its reading of the notarized envelope)
  { const DK = Object.keys(HARTA).filter((r) => r.startsWith('device.')); const X = P.device; const A = 'device-bundle'; const F = X.forged; const T1 = [X.transfers[0]];
    const pachet = (o = {}) => DV.bundle({ manufacture: X.manufacture, firmware: X.firmware, transfers: T1, authorization: X.authorization, attestation: X.attestation, ...o });
    const intrare = (b, o = {}) => ({ bundle: b, now: X.now, nonce: X.nonce, audience: X.audience, trustedManufacturers: X.trusted, statusLists: [X.lists.clean], firmwarePolicies: [X.policies.current], statusRecords: [X.records.active], ...o });
    const AP = { authenticity: 'PASSED' }, OPRIT = { authenticity: 'NOT_MEASURED' }, NI = { integrity: 'NOT_MEASURED' }, NA = { authenticity: 'NOT_MEASURED' }; const schimba = (c) => (c[0] === 'A' ? 'B' : 'A') + c.slice(1);
    const src = 'producers (device identity: manufacture, releaseFirmware, firmwarePolicy, transferOwnership, authorize, statusRecord, attest, proofOfDevice), five hybrid key pairs and two ML-DSA-65 device keys made and discarded at generation';
    const bd = 'device-bundle/sold-once.valid', bs = 'device-bundle/with-software.valid', bw = 'device-bundle/witnessed.valid', bm = 'device-bundle/manufacture-only.partial', bc = 'device-bundle/chain-only.partial', ba = 'device-bundle/attestation-only.partial';
    valid(bd, A, 'a device made by a manufacturer the verifier trusts, sold once, authorized by its owner, attesting to the verifier\'s nonce; the recall list, the firmware policy and the status registry were read', src, intrare(pachet()), { exercises: DK, levels: AP });
    valid(bs, A, 'the same device, the release names a Proof of Software attestation of its image and the verifier is handed it', src, intrare(pachet({ firmware: X.firmwareWithSoftware }), { softwareAttestation: X.software }), { exercises: DK, levels: AP });
    valid(bw, A, 'the same device with the AIP-23 envelope of its attestation and the verifier\'s own reading of when that envelope was on the chain', src, intrare(pachet({ anchor: { ...X.envelope, notarization: { chainId: X.reading.chainId, note: 'a claim written for this vector: nothing was notarized' } } }), { anchors: [X.reading] }), { exercises: DK, levels: AP });
    // what was not brought or not read: nothing fails, and the verdict is not VALID
    const fara = (id, titlu, baza, op, levels, o = {}) => valid(id, A, titlu, src, aplica(V.find((x) => x.id === baza).input, op), { exercises: DK, verdict: 'PARTIAL', levels: { ...AP, ...levels }, base: baza, mutation: op, ...o });
    const dinProd = (id, titlu, input, levels) => valid(id, A, titlu, src, input, { exercises: DK, verdict: 'PARTIAL', levels: { ...AP, ...levels } });
    fara('device-bundle/no-nonce.partial', 'the verifier gives no nonce: an old attestation could be replayed', bd, { op: 'remove', path: ['nonce'] }, NI);
    fara('device-bundle/no-audience.partial', 'the verifier gives no audience: an attestation made for another verifier would be accepted', bd, { op: 'remove', path: ['audience'] }, NI);
    fara('device-bundle/no-trusted-manufacturers.partial', 'the verifier names no manufacturer it trusts: anyone can sign a manufacture credential', bd, { op: 'remove', path: ['trustedManufacturers'] }, NA);
    fara('device-bundle/recall-list-not-read.partial', 'the manufacturer\'s recall list was not handed to the verifier', bd, { op: 'remove', path: ['statusLists', 0] }, NI);
    fara('device-bundle/firmware-policy-not-read.partial', 'no firmware policy was handed: a retracted or outdated firmware cannot be seen', bd, { op: 'remove', path: ['firmwarePolicies', 0] }, NI);
    fara('device-bundle/status-not-read.partial', 'the status registry was not read: a suspension or a retirement cannot be seen, so the verdict is not VALID', bd, { op: 'remove', path: ['statusRecords', 0] }, NI);
    fara('device-bundle/status-of-a-stranger.partial', 'the only status record handed is a stranger\'s: it is ignored, and the registry counts as not read', bd, { op: 'set', path: ['statusRecords', 0], value: X.records.retiredByStranger }, NI);
    fara('device-bundle/no-attestation.partial', 'the bundle brings no attestation: nothing was said by the device now', bd, { op: 'remove', path: ['bundle', 'attestation'] }, NI);
    fara('device-bundle/no-authorization.partial', 'the bundle brings no authorization: nothing says what the device may do', bd, { op: 'remove', path: ['bundle', 'authorization'] }, NI);
    fara('device-bundle/no-firmware.partial', 'the bundle brings no firmware release: the digest the device attests names nothing a manufacturer signed', bd, { op: 'remove', path: ['bundle', 'firmware'] }, NI);
    fara('device-bundle/software-not-read.partial', 'the release names a Proof of Software attestation that was not handed', bs, { op: 'remove', path: ['softwareAttestation'] }, NI);
    fara('device-bundle/notarization-not-read.partial', 'the envelope claims a notarization and the verifier read nothing on the chain: a claim is not a reading', bw, { op: 'remove', path: ['anchors'] }, { anchoring: 'NOT_MEASURED' });
    dinProd(bm, 'the manufacture credential alone: who made the device and which key is its key, nothing more', intrare(DV.bundle({ manufacture: X.manufacture }), { statusRecords: [] }), NI);
    dinProd(bc, 'the manufacture credential and two transfers: the device was sold twice', intrare(DV.bundle({ manufacture: X.manufacture, transfers: X.transfers }), { statusRecords: [] }), NI);
    dinProd(ba, 'an attestation alone: a key speaking for itself', intrare(DV.bundle({ attestation: X.attestation }), { statusRecords: [] }), NI);
    dinProd('device-bundle/hardware-root.partial', 'an attestation that carries a hardware root: this verifier does not judge one, and the verdict says so', intrare(pachet({ attestation: F.hardwareRoot })), NA);
    // revocations that have no effect: VALID stays VALID
    valid('device-bundle/suspension-lifted.valid', A, 'the owner suspended the device and later said active again: the later record of the same signer holds', src, aplica(aplica(V.find((x) => x.id === bd).input, { op: 'set', path: ['statusRecords', 0], value: X.records.suspendedByOwner }), { op: 'add', path: ['statusRecords', 1], value: X.records.activeLaterByOwner }), { exercises: DK, levels: AP });
    { const op = { op: 'add', path: ['statusRecords', 1], value: X.records.retiredByStranger }; valid('device-bundle/retired-by-a-stranger.valid', A, 'a "retired" record signed by a stranger is ignored', src, aplica(V.find((x) => x.id === bd).input, op), { exercises: DK, levels: AP, base: bd, mutation: op }); }
    // one operation on what the verifier brings, or on a field nobody hashed
    const d = (nume, titlu, op, r, o = {}) => invalid('device-bundle/sold-once.' + nume, titlu, bd, op, r, o);
    d('form', 'the file is of another kind', { op: 'set', path: ['bundle', 'kind'], value: 'aere-presentation' }, ['device.form'], { levels: OPRIT });
    d('form-null', 'the bundle is the JSON value null', { op: 'set', path: ['bundle'], value: null }, ['device.form'], { levels: OPRIT });
    d('manufacture-form', 'the credential inside is of another type', { op: 'set', path: ['bundle', 'manufacture', 'statement', 'type'], value: 'ExampleMembership' }, ['device.manufacture-form'], { levels: { ...OPRIT, ...NI } });
    d('manufacturer-trusted', 'the verifier trusts another manufacturer', { op: 'set', path: ['trustedManufacturers'], value: [X.strangerId] }, ['device.manufacturer-trusted']);
    // the hash of the signed credential is what the first transfer names: on a sold device a changed signature also unhooks the chain
    d('manufacture-signature-and-chain', 'the ML-DSA-65 half of the manufacturer\'s signature has one character changed on a device that was sold: the signature fails, and the first transfer no longer names this credential', { op: 'set', path: ['bundle', 'manufacture', 'signature', 'mldsa65'], value: schimba(X.manufacture.signature.mldsa65) }, ['device.manufacture-signature', 'device.transfer-prev']);
    d('manufacture-revoked', 'the manufacturer\'s current recall list has the bit of this device set', { op: 'set', path: ['statusLists', 0], value: X.lists.revoked }, ['device.manufacture-revoked']);
    d('manufacture-revoked-second-list', 'two current lists of the manufacturer, one of them recalls: a recall is not lifted by another list', { op: 'add', path: ['statusLists', 1], value: X.lists.revoked }, ['device.manufacture-revoked']);
    d('manufacture-status-list', 'the manufacturer signed a recall list that does not decompress', { op: 'set', path: ['statusLists', 0], value: X.lists.unreadable }, ['device.manufacture-status-list']);
    d('firmware-form', 'the sequence number of the release is a string', { op: 'set', path: ['bundle', 'firmware', 'statement', 'sequence'], value: '2' }, ['device.firmware-form'], { levels: OPRIT });
    d('firmware-signature', 'the ML-DSA-65 half of the release signature has one character changed', { op: 'set', path: ['bundle', 'firmware', 'signature', 'mldsa65'], value: schimba(X.firmware.signature.mldsa65) }, ['device.firmware-signature']);
    d('firmware-signature-version', 'the version label edited after the release was signed', { op: 'set', path: ['bundle', 'firmware', 'statement', 'version'], value: '9.9.9' }, ['device.firmware-signature']);
    d('firmware-retracted', 'the manufacturer retracted this release: its digest is in the current policy', { op: 'set', path: ['firmwarePolicies', 0], value: X.policies.retracts }, ['device.firmware-retracted']);
    d('firmware-retracted-second-policy', 'two current policies, one retracts the release: a retraction is not lifted by another policy', { op: 'add', path: ['firmwarePolicies', 1], value: X.policies.retracts }, ['device.firmware-retracted']);
    d('firmware-rollback', 'the manufacturer raised the floor above this release (sequence 2, floor 3): the firmware is outdated', { op: 'set', path: ['firmwarePolicies', 0], value: X.policies.floorThree }, ['device.firmware-rollback']);
    d('firmware-rollback-second-policy', 'two current policies, a loose one and a strict one: the strict floor holds', { op: 'add', path: ['firmwarePolicies', 1], value: X.policies.floorThree }, ['device.firmware-rollback']);
    d('transfer-form', 'the transfer is of another kind', { op: 'set', path: ['bundle', 'transfers', 0, 'statement', 'kind'], value: 'aere-device-transfer-v0' }, ['device.transfer-form'], { levels: { ...OPRIT, ...NI } });
    d('authorization-form', 'the authorization is of another kind', { op: 'set', path: ['bundle', 'authorization', 'statement', 'kind'], value: 'aere-delegation' }, ['device.authorization-form'], { levels: OPRIT });
    d('authorization-signature', 'the granted actions widened after the owner signed', { op: 'add', path: ['bundle', 'authorization', 'statement', 'actions', 2], value: 'zz.everything' }, ['device.authorization-signature']);
    d('status-retired', 'the manufacturer retired the device, and the registry was read', { op: 'add', path: ['statusRecords', 1], value: X.records.retiredByManufacturer }, ['device.status-retired']);
    d('status-suspended', 'the owner\'s latest record suspends the device', { op: 'add', path: ['statusRecords', 1], value: X.records.suspendedByOwner }, ['device.status-suspended']);
    d('attestation-form', 'the attestation is of another kind', { op: 'set', path: ['bundle', 'attestation', 'statement', 'kind'], value: 'aere-device-status' }, ['device.attestation-form'], { levels: OPRIT });
    d('attestation-signature', 'the action edited after the device signed', { op: 'set', path: ['bundle', 'attestation', 'statement', 'action'], value: 'door.unlock' }, ['device.attestation-signature']);
    d('attestation-signature-scheme', 'the attestation signature declares another scheme', { op: 'set', path: ['bundle', 'attestation', 'signature', 'alg'], value: 'ed25519' }, ['device.attestation-signature']);
    d('audience', 'the attestation was made for this verifier and is shown to another', { op: 'set', path: ['audience'], value: 'https://another-gateway.example' }, ['device.audience']);
    d('nonce', 'the verifier gave another nonce: the attestation is a replay', { op: 'set', path: ['nonce'], value: 'n-another' }, ['device.nonce']);
    d('freshness', 'the verifier\'s clock is an hour after the attestation was made', { op: 'set', path: ['now'], value: X.later }, ['device.freshness']);
    invalid('device-bundle/retired-then-active.status-retired', 'the manufacturer retired the device and the owner later said active: the manufacturer\'s retirement is never lifted', 'device-bundle/suspension-lifted.valid', { op: 'add', path: ['statusRecords', 2], value: X.records.retiredByManufacturer }, ['device.status-retired']);
    invalid('device-bundle/with-software.firmware-software', 'the Proof of Software attestation handed was edited: it no longer hashes to what the release names', bs, { op: 'set', path: ['softwareAttestation', 'statement', 'subject', 'version'], value: '2.0.1' }, ['device.firmware-software']);
    invalid('device-bundle/witnessed.witness-time', 'the verifier read the envelope on the chain ten minutes BEFORE the time the device wrote in its attestation', bw, { op: 'set', path: ['anchors', 0, 'at'], value: X.readingEarlier }, ['device.witness-time']);
    invalid('device-bundle/witnessed.witness-envelope', 'the envelope edited after its hash', bw, { op: 'set', path: ['bundle', 'anchor', 'statement', 'posture'], value: 'firmware-sequence-9' }, ['device.witness-envelope']);
    { const m = (nume, titlu, op) => invalid('device-bundle/manufacture-only.' + nume, titlu, bm, op, ['device.manufacture-signature']);
      m('manufacture-signature', 'the ML-DSA-65 half of the manufacturer\'s signature has one character changed', { op: 'set', path: ['bundle', 'manufacture', 'signature', 'mldsa65'], value: schimba(X.manufacture.signature.mldsa65) });
      m('manufacture-signature-ed25519', 'the Ed25519 half of the manufacturer\'s signature has one character changed', { op: 'set', path: ['bundle', 'manufacture', 'signature', 'ed25519'], value: schimba(X.manufacture.signature.ed25519) });
      m('manufacture-signature-no-ml-dsa', 'the ML-DSA-65 half of the manufacturer\'s signature removed: the classical half alone is not a signature here', { op: 'remove', path: ['bundle', 'manufacture', 'signature', 'mldsa65'] });
      m('manufacture-signature-model', 'the model edited after the manufacturer signed', { op: 'set', path: ['bundle', 'manufacture', 'statement', 'claims', 'model'], value: 'AX-900' }); }
    // one change at the producer: a link signed again by its key holder, the paths that moved declared
    const prod = (baza, nume, titlu, input, changed, r, nota, o = {}) => invalid(baza.replace(/\.[a-z]+$/, '.') + nume, titlu, baza, null, r, { producer: { note: nota, input, changed }, ...o });
    const cuM = (m) => intrare(DV.bundle({ manufacture: m }), { statusRecords: [] }), M_ = [['bundle', 'manufacture']];
    prod(bm, 'manufacturer-id', 'an impostor writes the trusted manufacturer\'s id beside its own keys and signs', cuM(F.manufacturerImpostor), M_, ['device.manufacturer-id'], 'another manufacturer wrote the trusted one\'s id beside its own keys and signed with its own keys');
    prod(bm, 'manufacture-holder', 'the manufacturer names somebody else as the holder of the credential (ownership without a signed transfer)', cuM(F.manufactureHolder), M_, ['device.manufacture-holder'], 'the manufacturer signed the credential with another identity as its holder');
    prod(bm, 'manufacture-window', 'the manufacture credential expired the day before', cuM(F.manufactureExpired), M_, ['device.manufacture-window'], 'the manufacturer issued the same credential valid until the day before');
    prod(bm, 'device-key', 'the manufacturer certifies an Ed25519 key as the device key: a classical key is not a post-quantum one because of the field it sits in', cuM(F.deviceKeyClassical), M_, ['device.device-key'], 'the manufacturer signed an Ed25519 public key as the device key, with the id of that key');
    prod(bm, 'device-id', 'the manufacturer signs a device id that the device key does not derive', cuM(F.deviceId), M_, ['device.device-id'], 'the manufacturer signed another device id beside the device key');
    prod(bm, 'unreadable', 'the manufacturer signed a validity that is not a time', cuM(F.manufactureTime), M_, ['device.unreadable'], 'the manufacturer signed validUntil "next year"', { levels: OPRIT });
    const cuL = (t) => intrare(DV.bundle({ manufacture: X.manufacture, transfers: t }), { statusRecords: [] }), L2 = [['bundle', 'transfers', 1]]; const cuT2 = (t) => cuL([X.transfers[0], t]);
    prod(bc, 'transfer-from', 'THE FORMER OWNER SELLS AGAIN: the second transfer is given by the manufacturer, who had already sold the device', cuT2(F.transferFromFormerOwner), L2, ['device.transfer-from'], 'the manufacturer, no longer the owner, signed the second transfer');
    prod(bc, 'transfer-prev', 'the second transfer names the manufacture credential instead of the first transfer', cuT2(F.transferPrev), L2, ['device.transfer-prev'], 'the owner signed a second transfer whose prev is not the first transfer');
    prod(bc, 'transfer-time', 'the second transfer is dated before the first', cuT2(F.transferBackdated), L2, ['device.transfer-time'], 'the owner signed a second transfer dated twenty days before');
    prod(bc, 'transfer-device', 'the second transfer is a transfer of another device', cuT2(F.transferOtherDevice), L2, ['device.transfer-device'], 'the owner signed a second transfer that names another device id');
    prod(bc, 'transfer-ids', 'the recipient id of the second transfer is not derived from the recipient keys', cuT2(F.transferIds), L2, ['device.transfer-ids'], 'the owner signed another recipient id beside the recipient keys');
    prod(bc, 'transfer-signature', 'the second transfer is signed by a stranger in the owner\'s name', cuT2(F.transferByStranger), L2, ['device.transfer-signature'], 'a stranger signed the owner\'s transfer statement');
    prod(bc, 'chain-length', 'a chain of sixty-five transfers', cuL(F.chainLong), [['bundle', 'transfers']], ['device.chain-length'], 'the two owners transferred the device to one another sixty-five times', { levels: OPRIT });
    const cuF = (f, x = X.attestation) => intrare(pachet({ firmware: f, attestation: x })), cuA = (a) => intrare(pachet({ authorization: a })), cuX = (x) => intrare(pachet({ attestation: x }));
    const BF = [['bundle', 'firmware']], BA = [['bundle', 'authorization']], BX = [['bundle', 'attestation']];
    prod(bd, 'firmware-signer', 'a release signed by somebody who is not the manufacturer of the device', cuF(F.firmwareByStranger), BF, ['device.firmware-signer'], 'a stranger released the same image for the same model and signed with its own keys', { levels: NI });
    prod(bd, 'firmware-model', 'a genuine release of the manufacturer for another model', cuF(F.firmwareOtherModel), BF, ['device.firmware-model'], 'the manufacturer released the same image for model BX-1');
    prod(bd, 'firmware-rollback-old-release', 'FIRMWARE ROLLED BACK: the device runs a genuine older release (sequence 1) and the manufacturer\'s floor is 3', intrare(pachet({ firmware: F.firmwareOld, attestation: F.attestationOfOld }), { firmwarePolicies: [X.policies.floorThree] }), [...BF, ...BX, ['firmwarePolicies', 0]], ['device.firmware-rollback'], 'the device attests the older release of the manufacturer, and the verifier read the policy with floor 3');
    prod(bd, 'attestation-firmware', 'the bundle shows the new release and the device says it runs the old digest', cuX(F.attestationOfOld), BX, ['device.attestation-firmware'], 'the device attested the digest and the sequence of the older release');
    prod(bd, 'authorization-owner', 'THE FORMER OWNER STILL SIGNS: the manufacturer, having sold the device, grants an authorization under the current head', cuA(F.authorizationByFormerOwner), BA, ['device.authorization-owner'], 'the previous owner signed an authorization under the current ownership head');
    prod(bd, 'authorization-ownership', 'the owner\'s authorization is given under the head of before the sale', cuA(F.authorizationOldHead), BA, ['device.authorization-ownership'], 'the owner signed an authorization that names the manufacture credential as the ownership head');
    prod(bd, 'authorization-window', 'the authorization expired an hour before', cuA(F.authorizationExpired), BA, ['device.authorization-window'], 'the owner granted the same actions from two days to one hour before');
    prod(bd, 'authorization-action', 'the device asks for an action its owner did not grant', cuA(F.authorizationOtherAction), BA, ['device.authorization-action'], 'the owner granted door.unlock only');
    prod(bd, 'authorization-device', 'an authorization of another device by the same owner', cuA(F.authorizationOtherDevice), BA, ['device.authorization-device'], 'the owner signed the same grant for another device id');
    prod(bd, 'authorization-signature-purpose', 'the owner\'s signature made for another purpose (status) shown as the signature of the authorization', cuA(F.authorizationPurpose), [['bundle', 'authorization', 'signature']], ['device.authorization-signature'], 'the owner signed the authorization statement with the purpose "status"');
    prod(bd, 'attestation-device', 'A CLONE WITH ANOTHER KEY: its own key and the id of that key, behind the real device\'s manufacture credential', cuX(F.cloneOwnId), BX, ['device.attestation-device'], 'another device key attested the same nonce, firmware, head and action');
    prod(bd, 'attestation-device-claimed-id', 'a clone with another key that claims the real device\'s id', cuX(F.cloneClaimsId), BX, ['device.attestation-device', 'device.attestation-key'], 'another device key signed the statement with its own key under the real device id');
    prod(bd, 'attestation-signature-clone', 'a clone keeps the real key in the statement and signs with its own', cuX(F.cloneSigns), [['bundle', 'attestation', 'signature']], ['device.attestation-signature'], 'another device key signed the real device\'s statement');
    prod(bd, 'attestation-ownership', 'the device names the ownership head of before the sale', cuX(F.attestationOldHead), BX, ['device.attestation-ownership'], 'the device attested under the manufacture credential as the ownership head');
    prod(ba, 'attestation-key', 'an attestation whose "ML-DSA-65" key is an Ed25519 key, signed with it, the signature declared ml-dsa-65', intrare(DV.bundle({ attestation: F.attestationClassical }), { statusRecords: [] }), BX, ['device.attestation-key'], 'an Ed25519 key attested under the ML-DSA-65 name, with the id of that key');
    prod(bw, 'witness-envelope-of-another', 'the envelope of another attestation attached to this one', intrare(pachet({ anchor: F.envelopeOfAnother }), { anchors: [X.reading] }), [['bundle', 'anchor']], ['device.witness-envelope'], 'the envelope of an attestation made one second later was attached');

    // ---- (2026-10-05, after an adversarial review) whose status record counts, and each half of the compound checks
    const REC = X.records, baza = (id) => V.find((x) => x.id === id).input;
    const tot = (id, titlu, b, op, levels = AP) => valid(id, A, titlu, src, aplica(baza(b), op), { exercises: DK, verdict: id.endsWith('.partial') ? 'PARTIAL' : 'VALID', levels, base: b, mutation: op });   // not INVALID, one operation from its base
    const adauga = (k, rec) => ({ op: 'add', path: ['statusRecords', k], value: rec });
    // the owner of NOW: its retirement counts whatever ownership head the record names, and with none
    d('status-retired-by-owner', 'the owner retired the device (its record names the current ownership head)', adauga(1, REC.retiredByOwner), ['device.status-retired']);
    d('status-retired-by-owner-no-head', 'THE OWNER OF NOW RETIRES THE DEVICE in a record that names no ownership head, beside its own current "active": it is the owner\'s record all the same', adauga(1, REC.retiredByOwnerNoHead), ['device.status-retired']);
    // sold on to a second identity: the records of the owner BEFORE do not bind the owner of now; they are named, and the verdict stands
    const br = 'device-bundle/resold.valid', bb = 'device-bundle/bought-back.valid';
    const cuLant = (l, o = {}) => intrare(DV.bundle({ manufacture: X.manufacture, firmware: X.firmware, transfers: l.transfers, authorization: l.authorization, attestation: l.attestation }), o);
    valid(br, A, 'the same device sold on by its first owner to a second identity, which authorizes it and says active under the new ownership head', src, cuLant(X.resold, { statusRecords: [REC.activeBySecond] }), { exercises: DK, levels: AP });
    tot('device-bundle/resold-after-retirement.valid', 'RETIREMENT, THEN A SALE: the first owner retired the device and then sold it. Its retirement does not bind the owner of now (a seller could date one before the sale after it); the verifier names it and what it says, and the verdict stands', br, adauga(1, REC.retiredByFirstOwner));
    tot('device-bundle/resold-after-suspension.valid', 'suspension, then a sale: the same, the state the verifier names is "suspended"', br, adauga(1, REC.suspendedByFirstOwner));
    tot('device-bundle/resold-seller-retires-after.valid', 'the seller signs a retirement under the NEW ownership head, after the sale: it does not bind the owner of now, and is named', br, adauga(1, REC.retiredByFirstOwnerUnderNewHead));
    invalid('device-bundle/resold.status-retired-by-manufacturer', 'the manufacturer\'s retirement is never lifted: not by a sale either', br, adauga(1, REC.retiredByManufacturer), ['device.status-retired']);
    // sold, and bought back: what the owner signed under its FIRST ownership holds now that it owns the device again
    valid(bb, A, 'the same device sold twice and bought back by its first owner, which says active under its third ownership head', src, cuLant(X.boughtBack, { statusRecords: [REC.activeUnderThirdHead] }), { exercises: DK, levels: AP });
    invalid('device-bundle/bought-back.status-suspended-first-ownership', 'the suspension the owner signed under its FIRST ownership holds now that it owns the device again (it can only harm itself)', bb, adauga(1, REC.suspendedByOwner), ['device.status-suspended']);
    invalid('device-bundle/bought-back.status-retired-first-ownership', 'the retirement the owner signed under its first ownership holds as well', bb, adauga(1, REC.retiredByOwner), ['device.status-retired']);
    // records that are named and change nothing
    tot('device-bundle/retired-under-an-id-not-derived.valid', 'a "retired" record signed with the owner\'s keys under an id those keys do not derive is not the owner\'s record: ignored', bd, adauga(1, REC.retiredOwnerKeysOtherId));
    tot('device-bundle/retirement-of-another-device.valid', 'the registry also holds the manufacturer\'s retirement of ANOTHER device: it does not concern this one', bd, adauga(1, REC.retiredOtherDevice));
    tot('device-bundle/retirement-not-yet-in-effect.valid', 'the manufacturer dated a retirement 120 s after the verifier\'s clock (beyond the tolerance of 60 s): it is not in effect yet, and the verifier names it', bd, adauga(1, REC.retiredByManufacturerAhead));
    // the firmware policy: of another model, expired, or one that cannot be read
    tot('device-bundle/policy-of-another-model.partial', 'the only firmware policy handed is the manufacturer\'s policy for another model', bd, { op: 'set', path: ['firmwarePolicies', 0], value: X.policies.otherModel }, { ...AP, ...NI });
    tot('device-bundle/policy-expired.partial', 'the only firmware policy handed has expired', bd, { op: 'set', path: ['firmwarePolicies', 0], value: X.policies.expired }, { ...AP, ...NI });
    tot('device-bundle/policy-unreadable.partial', 'A SIGNED POLICY WHOSE RETRACTED ENTRY IS NOT A DIGEST (the 64 hex digits of this release without 0x) is not read as a policy that retracts nothing', bd, { op: 'set', path: ['firmwarePolicies', 0], value: X.policies.retractedNotADigest }, { ...AP, ...NI });
    tot('device-bundle/policy-unreadable-beside-a-clean-one.partial', 'the same policy beside a clean current one: still not read as clean', bd, { op: 'add', path: ['firmwarePolicies', 1], value: X.policies.retractedNotADigest }, { ...AP, ...NI });
    // the attestation's time: a tolerance for a clock that runs fast, never a date chosen in the future
    { const input = cuX(X.attestationJustAhead); valid('device-bundle/attested-just-ahead.valid', A, 'the device dated its attestation 30 s after the verifier\'s clock: inside the tolerance of 60 s', src, input, { exercises: DK, levels: AP }); }
    prod(bd, 'freshness-ahead', 'AN ATTESTATION DATED 120 s AHEAD of the verifier\'s clock: beyond its tolerance of 60 s, well inside the allowed age', cuX(F.attestationAhead), BX, ['device.freshness'], 'the device dated the same attestation 120 s after the verifier\'s clock');
    prod(bd, 'attestation-firmware-sequence', 'the device attests the digest of the release shown under another sequence number', cuX(F.attestationOtherSequence), BX, ['device.attestation-firmware'], 'the device attested the digest of the release with sequence 9');
    prod(bd, 'attestation-firmware-digest', 'the device attests the sequence number of the release shown with another digest', cuX(F.attestationOtherDigest), BX, ['device.attestation-firmware'], 'the device attested the digest of the older release with the sequence of the new one');
    // the authorization window, judged on the verifier's clock AND at the time the device attested
    prod(bd, 'authorization-window-not-yet', 'the authorization begins in an hour', cuA(F.authorizationNotYet), BA, ['device.authorization-window'], 'the owner granted the same actions from an hour later');
    prod(bd, 'authorization-window-after-attestation', 'the authorization was not in force yet when the device attested: it begins 63 s after the attestation (on the verifier\'s clock, with its tolerance, it has begun)', cuA(F.authorizationAfterAttestation), BA, ['device.authorization-window'], 'the owner granted the same actions from 63 s after the attestation');
    prod(bd, 'authorization-window-ended-between', 'the authorization ended between the attestation and the verification', cuA(F.authorizationEndedBetween), BA, ['device.authorization-window'], 'the owner granted the same actions until 2 s after the attestation, 3 s before the verifier\'s clock');
    // the manufacture credential: not valid yet; a holder that is the manufacturer in one half only; the device key in another base64 text
    prod(bm, 'manufacture-window-not-yet', 'the manufacture credential is not valid yet: it starts the day after', cuM(F.manufactureNotYet), M_, ['device.manufacture-window'], 'the manufacturer issued the same credential valid from the day after');
    prod(bm, 'manufacture-holder-other-id', 'the manufacture credential names as holder another id beside the manufacturer\'s own keys', cuM(F.manufactureHolderOtherId), M_, ['device.manufacture-holder'], 'the manufacturer signed a holder with its own keys under another id');
    prod(bm, 'manufacture-holder-other-keys', 'the manufacture credential names as holder the manufacturer\'s id beside other keys', cuM(F.manufactureHolderOtherKeys), M_, ['device.manufacture-holder'], 'the manufacturer signed a holder with its own id beside the keys of somebody else');
    prod(bm, 'device-key-not-canonical', 'the manufacturer certifies the device key written in another base64 text (a padding character added): one key has one text', cuM(F.deviceKeyNotCanonical), M_, ['device.device-key'], 'the manufacturer signed the same device key with a padding character added to its text');
    prod(ba, 'attestation-key-not-canonical', 'the attestation carries the device key in another base64 text', intrare(DV.bundle({ attestation: F.attestationKeyNotCanonical }), { statusRecords: [] }), BX, ['device.attestation-key'], 'the device signed the same statement with a padding character added to the text of its key');
    // the ownership chain: the position of a transfer; and, with no manufacture credential beside it, the id of who gives the first one
    prod(bc, 'transfer-prev-position', 'the second transfer carries position 7 (the hash of the link before it is right)', cuT2(F.transferPosition), L2, ['device.transfer-prev'], 'the owner signed the second transfer with the sequence number 7');
    const bu = 'device-bundle/chain-unrooted.partial';
    dinProd(bu, 'one transfer with no manufacture credential beside it: the chain has nothing to start from and is checked only against itself', intrare(DV.bundle({ transfers: T1 }), { statusRecords: [] }), NI);
    prod(bu, 'transfer-ids-giver', 'with no manufacture credential beside it, the GIVER of the first transfer carries an id its keys do not derive', intrare(DV.bundle({ transfers: [F.transferGiverId] }), { statusRecords: [] }), [['bundle', 'transfers', 0]], ['device.transfer-ids'], 'the giver signed the first transfer under another id beside its own keys');
    // a signature has ONE text: the same bytes in another base64 text are refused (one operation each, on the text of a signature)
    const AB = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
    const altText = (s) => { const p = s.indexOf('='); const t = p < 0 ? s + '=' : s.slice(0, p - 1) + AB[AB.indexOf(s[p - 1]) ^ 1] + s.slice(p); if (t === s || !Buffer.from(t, 'base64').equals(Buffer.from(s, 'base64'))) throw new Error('altText: not the same bytes in another text'); return t; };
    invalid('device-bundle/chain-only.transfer-signature-not-canonical', 'the Ed25519 half of the second transfer\'s signature is the same bytes in another base64 text (the unused bits of its last character changed)', bc, { op: 'set', path: ['bundle', 'transfers', 1, 'signature', 'ed25519'], value: altText(X.transfers[1].signature.ed25519) }, ['device.transfer-signature']);
    d('attestation-signature-not-canonical', 'the attestation signature is the same bytes in another base64 text (a padding character added)', { op: 'set', path: ['bundle', 'attestation', 'signature', 'value'], value: altText(X.attestation.signature.value) }, ['device.attestation-signature']);
    invalid('device-bundle/manufacture-only.manufacture-signature-not-canonical', 'the ML-DSA-65 half of the manufacturer\'s signature is the same bytes in another base64 text', bm, { op: 'set', path: ['bundle', 'manufacture', 'signature', 'mldsa65'], value: altText(X.manufacture.signature.mldsa65) }, ['device.manufacture-signature']);

    // ---- the other conditions of the compound checks (each vector is written for ONE condition; the control of the halves plants each out)
    // status: who lifts a suspension, what expires, what a date that cannot be read undoes
    tot('device-bundle/bought-back-active-of-first-ownership.partial', 'bought back: the only record is the owner\'s "active" of its FIRST ownership, which is not believed under another ownership head', bb, { op: 'set', path: ['statusRecords', 0], value: REC.active }, { ...AP, ...NI });
    invalid('device-bundle/suspension-lifted.status-suspended-by-manufacturer', 'the manufacturer suspended the device: the owner\'s later "active" does not lift a suspension it did not make', 'device-bundle/suspension-lifted.valid', { op: 'set', path: ['statusRecords', 0], value: REC.suspendedByManufacturer }, ['device.status-suspended']);
    d('status-suspended-record-expired', 'a suspension does not expire with its record: the record is past its validity and still holds', { op: 'set', path: ['statusRecords', 0], value: REC.suspendedByOwnerExpired }, ['device.status-suspended']);
    tot('device-bundle/active-record-expired.partial', 'the only "active" record has expired: the registry must be read again', bd, { op: 'set', path: ['statusRecords', 0], value: REC.activeExpired }, { ...AP, ...NI });
    d('status-suspended-same-number', 'two records of the owner with the same number, one says suspended: the stricter holds', adauga(1, REC.suspendedSameNumber), ['device.status-suspended']);
    d('status-retired-date-not-a-time', 'a retirement of the manufacturer whose date is not a time is applied all the same', adauga(1, REC.retiredByManufacturerNoDate), ['device.status-retired']);
    d('status-retired-dated-just-ahead', 'a retirement the manufacturer dated 30 s after the verifier\'s clock is inside the tolerance: in effect', adauga(1, REC.retiredByManufacturerJustAhead), ['device.status-retired']);
    // the recall list and the firmware policy: whose, and when
    tot('device-bundle/recall-list-of-another-manufacturer.partial', 'the only recall list handed has the right id and is signed by ANOTHER manufacturer (it recalls the device): it is not the manufacturer\'s list', bd, { op: 'set', path: ['statusLists', 0], value: X.lists.byAnotherManufacturer }, { ...AP, ...NI });
    tot('device-bundle/recall-list-expired.partial', 'the only recall list handed has expired: it is not read as "not recalled"', bd, { op: 'set', path: ['statusLists', 0], value: X.lists.expired }, { ...AP, ...NI });
    tot('device-bundle/policy-not-yet.partial', 'the only firmware policy handed is not in force yet', bd, { op: 'set', path: ['firmwarePolicies', 0], value: X.policies.notYet }, { ...AP, ...NI });
    tot('device-bundle/policy-floor-unreadable-beside-a-clean-one.partial', 'a signed policy whose floor is not a whole number, beside a clean one', bd, { op: 'add', path: ['firmwarePolicies', 1], value: X.policies.floorNotANumber }, { ...AP, ...NI });
    tot('device-bundle/policy-validity-unreadable-beside-a-clean-one.partial', 'a signed policy whose validity is not a time, beside a clean one', bd, { op: 'add', path: ['firmwarePolicies', 1], value: X.policies.validityNotATime }, { ...AP, ...NI });
    d('firmware-retracted-upper-case', 'the manufacturer\'s tooling wrote the retracted digest in upper case: it is the same digest', { op: 'set', path: ['firmwarePolicies', 0], value: X.policies.retractsUpperCase }, ['device.firmware-retracted']);
    { const alta = clona(X.software); alta.statement.subject.version = '2.0.1'; alta.statementHash = sha256(Buffer.from(JSON.stringify(alta.statement), 'utf8'));
      prod(bs, 'firmware-software-not-the-one-named', 'the Proof of Software attestation handed lists the image and is NOT the one the release names', intrare(pachet({ firmware: X.firmwareWithSoftware }), { softwareAttestation: alta }), [['softwareAttestation']], ['device.firmware-software'], 'another attestation of the same image was handed: its statement differs and its hash was recomputed'); }
    // ownership and authorization
    prod(bc, 'transfer-time-future', 'the second transfer is dated a month after the verifier\'s clock', cuT2(F.transferFuture), L2, ['device.transfer-time'], 'the owner signed a second transfer dated thirty days ahead');
    const cuAX = (a_, x_) => intrare(pachet({ authorization: a_, attestation: x_ }));
    prod(bd, 'authorization-window-begins-after-tolerance', 'the authorization begins after the verifier\'s clock and its tolerance; the attestation, dated 35 s ahead, is later still', cuAX(F.authorizationBeginsAfterTolerance, F.attestationAheadInTolerance), [...BA, ...BX], ['device.authorization-window'], 'the owner granted the same actions from 70 s after the verifier\'s clock, and the device dated its attestation 35 s ahead');
    prod(bd, 'authorization-window-ends-before-attestation', 'the authorization ends before the time the device wrote in its attestation (dated 35 s ahead, inside the tolerance)', cuAX(F.authorizationEndsBeforeAttestation, F.attestationAheadInTolerance), [...BA, ...BX], ['device.authorization-window'], 'the owner granted the same actions until 1 s after the verifier\'s clock, and the device dated its attestation 35 s ahead');
    // with no manufacture credential beside them, the id of who signs a release and of who grants is derived from its keys here alone
    const brl = 'device-bundle/release-only.partial', bg = 'device-bundle/grant-only.partial';
    dinProd(brl, 'a firmware release alone: nothing says which device it is for', intrare(DV.bundle({ firmware: X.firmware }), { statusRecords: [] }), NI);
    prod(brl, 'firmware-signer-id', 'with no manufacture credential beside it, the signer of the release carries an id its keys do not derive', intrare(DV.bundle({ firmware: F.firmwareSignerId }), { statusRecords: [] }), BF, ['device.firmware-signer'], 'the signer signed the release under another id beside its own keys');
    dinProd(bg, 'an authorization and an attestation with no chain beside them: nothing says whose the device is', intrare(DV.bundle({ authorization: X.authorization, attestation: X.attestation }), { statusRecords: [] }), NI);
    prod(bg, 'authorization-owner-id', 'with no chain beside it, the owner that grants carries an id its keys do not derive', intrare(DV.bundle({ authorization: F.authorizationOwnerId, attestation: X.attestation }), { statusRecords: [] }), BA, ['device.authorization-owner'], 'the owner signed the authorization under another id beside its own keys');
    dinProd('device-bundle/manufacture-hardware-root.partial', 'a manufacture credential that carries a hardware root (an endorsement of the device key): this verifier does not judge one, and the verdict says so', cuM(F.manufactureHardwareRoot), { ...NI, ...NA });
    // the witness, and the form of the bundle
    { const fals2 = clona(X.envelope); fals2.statement.deviceId = F.cloneOwnId.statement.deviceId; fals2.statementHash = sha256(Buffer.from(JSON.stringify(fals2.statement), 'utf8'));
      prod(bw, 'witness-envelope-other-device', 'a forged envelope: the hash of this attestation under ANOTHER device id, its statementHash recomputed', intrare(pachet({ anchor: fals2 }), { anchors: [X.reading] }), [['bundle', 'anchor']], ['device.witness-envelope'], 'the envelope was rewritten with another device id and hashed again'); }
    tot('device-bundle/reading-of-another-envelope.partial', 'the verifier\'s reading is of ANOTHER envelope: the notarization this one claims was not read', bw, { op: 'set', path: ['anchors', 0, 'statementHash'], value: '0x' + '22'.repeat(32) }, { ...AP, anchoring: 'NOT_MEASURED' });
    // signed by who may, and not readable by this verifier: never read as clean
    tot('device-bundle/recall-list-unreadable-beside-a-clean-one.partial', 'a recall list of the manufacturer whose validity is not a time (it recalls the device), beside a clean current one: it is not read as "not recalled"', bd, { op: 'add', path: ['statusLists', 1], value: X.lists.validityNotATime }, { ...AP, ...NI });
    tot('device-bundle/policy-of-another-version-beside-a-clean-one.partial', 'a signed policy of a version this verifier does not read (it retracts the release), beside a clean one', bd, { op: 'add', path: ['firmwarePolicies', 1], value: X.policies.otherVersion }, { ...AP, ...NI });
    tot('device-bundle/status-record-of-another-version.partial', 'a record signed by the manufacturer in a version this verifier does not read (it says retired), beside the owner\'s current "active": the registry is not read as clean', bd, adauga(1, REC.retiredByManufacturerOtherVersion), { ...AP, ...NI });
    tot('device-bundle/reading-in-milliseconds.partial', 'the verifier\'s reading of this envelope carries its time in milliseconds: it is not a reading, and the notarization claimed counts as not read', bw, { op: 'set', path: ['anchors', 0, 'at'], value: X.reading.at * 1000 }, { ...AP, anchoring: 'NOT_MEASURED' });
    d('form-version', 'a bundle of another version', { op: 'set', path: ['bundle', 'v'], value: 2 }, ['device.form'], { levels: OPRIT });
    d('form-transfers-not-a-list', 'a bundle whose transfers are not a list', { op: 'set', path: ['bundle', 'transfers'], value: 'x' }, ['device.form'], { levels: OPRIT });
    // ---- (2026-10-06, after a second adversarial review) the conditions that had no vector: the order of a list, an ending 30 s past, a
    // form the producers refuse to write; then what is handed in another shape, the device id as written, a link with a member more
    const R2 = X.r2, Q2 = R2.records, cuS = (l) => intrare(pachet(), { statusRecords: l }), SR_ = [['statusRecords']];
    prod(bd, 'status-suspended-highest-number-listed-first', 'the registry lists [suspended 5, active 3]: the record with the highest number holds, not the last one in the list', cuS([Q2.suspendedFive, Q2.activeThree]), SR_, ['device.status-suspended'], 'the owner signed "suspended" as its record 5 and "active" as its record 3, and the registry lists them in that order');
    prod(bd, 'status-suspended-same-number-listed-first', 'the registry lists [suspended 5, active 5]: of two records with one number the stricter holds, whichever comes last', cuS([Q2.suspendedFive, Q2.activeFive]), SR_, ['device.status-suspended'], 'the owner signed "suspended" and "active" under the same number 5, and the registry lists the suspension first');
    valid('device-bundle/suspension-lifted-listed-first.valid', A, 'the registry lists [active 6, suspended 5]: the later record of the signer lifts its suspension, whatever the order of the list', src, cuS([Q2.activeSix, Q2.suspendedFive]), { exercises: DK, levels: AP });
    tot('device-bundle/active-record-number-not-whole.partial', 'the only record is an "active" of the owner whose number is not whole (1.5): it cannot be placed in order, and is not believed', bd, { op: 'set', path: ['statusRecords', 0], value: Q2.activeNumberNotWhole }, { ...AP, ...NI });
    tot('device-bundle/suspended-record-number-as-text.partial', 'beside a current "active", a "suspended" of the owner whose number is written as text ("7"): it cannot be placed in order, and is not passed over', bd, adauga(1, Q2.suspendedNumberAsText), { ...AP, ...NI });
    tot('device-bundle/active-record-expired-30s.partial', 'the only "active" expired 30 s before the verifier\'s clock: an ending has no tolerance', bd, { op: 'set', path: ['statusRecords', 0], value: Q2.activeExpired30s }, { ...AP, ...NI });
    tot('device-bundle/active-record-validity-with-offset.partial', 'the only record is an "active" whose validity is written with a zone offset (+03:00): not an RFC 3339 UTC time, and not believed', bd, { op: 'set', path: ['statusRecords', 0], value: Q2.activeValidityWithOffset }, { ...AP, ...NI });
    tot('device-bundle/recall-list-of-another-id.partial', 'the only recall list handed is the manufacturer\'s own, current and clean, under ANOTHER id than the one the credential names', bd, { op: 'set', path: ['statusLists', 0], value: R2.lists.otherId }, { ...AP, ...NI });
    tot('device-bundle/recall-list-of-another-id-beside.valid', 'beside the list the credential names, another list of the manufacturer whose bit 7 is set: it is the bit of another list, not a recall of this device', bd, { op: 'add', path: ['statusLists', 1], value: R2.lists.otherIdRevoked });
    tot('device-bundle/recall-list-expired-30s.partial', 'the only recall list expired 30 s before the verifier\'s clock: an ending has no tolerance', bd, { op: 'set', path: ['statusLists', 0], value: R2.lists.expired30s }, { ...AP, ...NI });
    tot('device-bundle/policy-expired-30s.partial', 'the only firmware policy expired 30 s before the verifier\'s clock: an ending has no tolerance', bd, { op: 'set', path: ['firmwarePolicies', 0], value: R2.policies.expired30s }, { ...AP, ...NI });
    tot('device-bundle/policy-floor-negative.partial', 'a signed policy with a negative floor (-1), the only one handed: not read as a floor', bd, { op: 'set', path: ['firmwarePolicies', 0], value: R2.policies.floorNegative }, { ...AP, ...NI });
    prod(bm, 'manufacture-window-expired-30s', 'the manufacture credential expired 30 s before the verifier\'s clock: an ending has no tolerance', cuM(R2.manufactureExpired30s), M_, ['device.manufacture-window'], 'the manufacturer issued the same credential valid until 30 s before the verifier\'s clock');
    dinProd('device-bundle/manufacture-begins-in-tolerance.partial', 'the manufacture credential alone, beginning 30 s after the verifier\'s clock: a beginning has the tolerance of 60 s, and nothing refuses it', cuM(R2.manufactureBeginsInTolerance), NI);
    prod(bm, 'manufacture-form-selective-disclosure', 'a manufacture credential with a claim under selective disclosure, signed by the manufacturer: every claim of a device is in the clear', cuM(R2.manufactureSelectiveDisclosure), M_, ['device.manufacture-form'], 'the manufacturer signed the same credential with an entry in its list of claims under selective disclosure', { levels: { ...OPRIT, ...NI } });
    prod(bs, 'firmware-software-not-a-proof-of-software', 'the release names, by its hash, an attestation that is not a Proof of Software attestation, and that one is handed', intrare(pachet({ firmware: R2.firmwareNamesNotProofOfSoftware }), { softwareAttestation: R2.notProofOfSoftware }), [...BF, ['softwareAttestation']], ['device.firmware-software'], 'the manufacturer signed a release that names the hash of a statement of another kind, and that statement was handed to the verifier');
    d('authorization-signature-scheme', 'the authorization signature (the right bytes) declares another scheme', { op: 'set', path: ['bundle', 'authorization', 'signature', 'alg'], value: 'rsa-pss' }, ['device.authorization-signature']);
    prod(bd, 'unreadable-time-without-zone', 'an authorization signed by the owner whose end is written without a time zone (a parser would read it as local time): not an RFC 3339 UTC time', cuA(R2.authorizationEndWithoutZone), BA, ['device.unreadable'], 'the owner signed the same authorization with its end written without the Z', { levels: OPRIT });
    prod(bd, 'freshness-330s', 'an attestation made 330 s before the verifier\'s clock: 30 s past the allowed age of 300 s', cuX(R2.attestationOld330s), BX, ['device.freshness'], 'the device dated the same attestation 330 s before the verifier\'s clock');
    valid('device-bundle/attested-300s-before.valid', A, 'an attestation made exactly 300 s before the verifier\'s clock: at the edge of the allowed age, inside it', src, cuX(R2.attestationOld300s), { exercises: DK, levels: AP });
    dinProd('device-bundle/chain-of-64.partial', 'the manufacture credential and a chain of exactly 64 transfers, the most that is read: read', cuL(R2.chainOf64), NI);
    // the witness: which of two readings, the kind of the envelope and of its statement, a time that is not a number
    const citire2 = { statementHash: X.reading.statementHash, at: X.readingEarlier, chainId: X.reading.chainId };
    invalid('device-bundle/witnessed.witness-time-second-reading', 'two readings of the envelope, the second one ten minutes BEFORE the time the device wrote in its attestation: the earliest reading is the bound', bw, { op: 'add', path: ['anchors', 1], value: citire2 }, ['device.witness-time']);
    prod(bw, 'witness-time-earlier-reading-first', 'the same two readings in the other order', aplica(aplica(baza(bw), { op: 'set', path: ['anchors', 0], value: citire2 }), { op: 'add', path: ['anchors', 1], value: X.reading }), [['anchors']], ['device.witness-time'], 'the verifier made two readings of the envelope, the earlier one listed first');
    invalid('device-bundle/witnessed.witness-envelope-kind', 'the envelope carries the kind of another envelope, the rest untouched', bw, { op: 'set', path: ['bundle', 'anchor', 'kind'], value: 'aere-proof-of-ai-attestation' }, ['device.witness-envelope']);
    prod(bw, 'witness-envelope-statement-kind', 'the statement of the envelope is of another kind, its hash recomputed', intrare(pachet({ anchor: R2.envelopeStatementOtherKind }), { anchors: [X.reading] }), [['bundle', 'anchor']], ['device.witness-envelope'], 'the envelope was rewritten with a statement of another kind and hashed again');
    tot('device-bundle/reading-time-as-text.partial', 'the verifier\'s reading carries its time as text, ten minutes before the date of the attestation: it is not a reading (as a number it would refuse the attestation)', bw, { op: 'set', path: ['anchors', 0, 'at'], value: String(X.readingEarlier) }, { ...AP, anchoring: 'NOT_MEASURED' });
    // what the verifier is handed in another shape is not read, and the verdict says so
    tot('device-bundle/registry-with-a-list-inside.partial', 'the registry handed as [active, [retired]] (a list inside the list): the retirement was not read, and the verdict is not VALID', bd, adauga(1, [REC.retiredByManufacturer]), { ...AP, ...NI });
    tot('device-bundle/registry-with-a-registry-object-inside.partial', 'the registry handed as [active, { records: [retired] }] (a registry object as an element): what is inside was not read', bd, adauga(1, { records: [REC.retiredByManufacturer] }), { ...AP, ...NI });
    tot('device-bundle/policies-with-a-list-inside.partial', 'the policies handed as [clean, [one that retracts this release]]: what is inside the inner list was not read', bd, { op: 'add', path: ['firmwarePolicies', 1], value: [X.policies.retracts] }, { ...AP, ...NI });
    tot('device-bundle/recall-lists-with-a-list-inside.partial', 'the recall lists handed as [clean, [one that recalls this device]]: what is inside the inner list was not read', bd, { op: 'add', path: ['statusLists', 1], value: [X.lists.revoked] }, { ...AP, ...NI });
    tot('device-bundle/readings-with-a-list-inside.partial', 'the readings handed as [[a reading ten minutes before the date of the attestation]]: it was not read', bw, { op: 'set', path: ['anchors', 0], value: [citire2] }, { ...AP, anchoring: 'NOT_MEASURED' });
    // the device id a status record names is compared like a digest; one that is not a device id is not passed over when its signer may retire the device
    d('status-retired-device-id-upper-case', 'THE MANUFACTURER\'S RETIREMENT names the device id with its hex in upper case (its tooling writes it so): it is this device', adauga(1, Q2.retiredByManufacturerUpperCaseId), ['device.status-retired']);
    tot('device-bundle/active-record-device-id-upper-case.valid', 'the only record is the owner\'s "active" with the device id in upper case: it is this device\'s record', bd, { op: 'set', path: ['statusRecords', 0], value: Q2.activeUpperCaseId });
    tot('device-bundle/status-record-device-id-not-an-id.partial', 'THE OWNER\'S RETIREMENT names the device id with a space after it: not a device id, and it may be meant for this device, so the registry is not read as clean', bd, adauga(1, Q2.retiredByOwnerIdWithSpace), { ...AP, ...NI });
    // another manufacturer the verifier trusts speaks about this device key: not applied, and not passed over
    dinProd('device-bundle/status-of-another-trusted-manufacturer.partial', 'ANOTHER manufacturer, which the verifier also trusts, signed a retirement of this device key: it is not applied to another manufacturer\'s device, and the verdict is not VALID', intrare(pachet(), { trustedManufacturers: R2.trustedBoth, statusRecords: [REC.active, Q2.retiredByOtherManufacturer] }), NI);
    tot('device-bundle/status-of-an-untrusted-manufacturer.valid', 'the same record from a manufacturer the verifier does not trust is a stranger\'s record: ignored', bd, adauga(1, Q2.retiredByOtherManufacturer));
    // a link is exactly { statement, signature } and a signature exactly its members: one member more is another text of the same signed statement
    const mm = (id, titlu, b, cale, r) => invalid(id, titlu, b, { op: 'add', path: cale, value: 'x' }, r);
    mm('device-bundle/chain-only.transfer-signature-member-more', 'the last transfer with a member more in its signature object (the statement and the signature bytes untouched): one link would have two hashes', bc, ['bundle', 'transfers', 1, 'signature', 'note'], ['device.transfer-signature']);
    mm('device-bundle/chain-only.transfer-member-more', 'the last transfer with a member more beside its statement and its signature', bc, ['bundle', 'transfers', 1, 'note'], ['device.transfer-signature']);
    mm('device-bundle/manufacture-only.manufacture-member-more', 'the manufacture credential with a member more beside its statement and its signature', bm, ['bundle', 'manufacture', 'note'], ['device.manufacture-signature']);
    mm('device-bundle/manufacture-only.manufacture-signature-member-more', 'the manufacture credential with a member more in its signature object', bm, ['bundle', 'manufacture', 'signature', 'note'], ['device.manufacture-signature']);
    mm('device-bundle/release-only.firmware-member-more', 'the firmware release with a member more beside its statement and its signature', brl, ['bundle', 'firmware', 'note'], ['device.firmware-signature']);
    mm('device-bundle/grant-only.authorization-member-more', 'the authorization with a member more beside its statement and its signature', bg, ['bundle', 'authorization', 'note'], ['device.authorization-signature']);
    mm('device-bundle/attestation-only.attestation-member-more', 'the attestation with a member more beside its statement and its signature', ba, ['bundle', 'attestation', 'note'], ['device.attestation-signature']);
    mm('device-bundle/attestation-only.attestation-signature-member-more', 'the attestation with a member more in its signature object', ba, ['bundle', 'attestation', 'signature', 'note'], ['device.attestation-signature']);
    tot('device-bundle/active-record-signature-member-more.partial', 'a status record with a member more in its signature object is not a signed record: the only "active" is not believed', bd, { op: 'add', path: ['statusRecords', 0, 'signature', 'note'], value: 'x' }, { ...AP, ...NI }); }
  // (K) an SD-JWT presentation (IETF RFC 9901; 2026-10-18): the RFC's own example (ES256, the key of Appendix A.5), the tokens @sd-jwt/core
  // issued and presented (the interop fixtures of the identity component, derived from that library's real output), and ours with AERE keys.
  // The verifier stops at its first refusal: an integrity refusal leaves authenticity not reached, an authenticity refusal leaves integrity not reached
  const curat = (o) => JSON.parse(JSON.stringify(o));
  const schimbate = (a, b) => [...new Set([...Object.keys(a), ...Object.keys(b)])].filter((k) => JSON.stringify(a[k]) !== JSON.stringify(b[k])).sort().map((k) => [k]);
  { const SK = Object.keys(HARTA).filter((r) => r.startsWith('sdjwt.')); const A = 'sdjwt-presentation'; const RFC = citeste(FIX.rfc); const IO = citeste(FIX.interop); const X = P.sdjwt;
    const AP = { authenticity: 'PASSED' }; const nivelul = (r) => (HARTA[r].level === 'authenticity' ? { integrity: 'NOT_MEASURED', authenticity: 'FAILED' } : { authenticity: 'NOT_MEASURED' });
    const inv = (id, titlu, baza, op, r) => invalid(id, titlu, baza, op, [r], { levels: nivelul(r) });
    const prod = (id, titlu, baza, sdJwt, r, nota, extra = {}) => { const b = V.find((x) => x.id === baza); if (!b) throw new Error('no base ' + baza); const input = curat({ ...clona(b.input), sdJwt, ...extra }); invalid(id, titlu, baza, null, [r], { levels: nivelul(r), producer: { note: nota, input, changed: schimbate(b.input, input) } }); };
    const srcRfc = 'IETF RFC 9901 Section 5 and Appendix A.5 (code components, Revised BSD License), via fixturi-rfc9901.json of the identity component';
    const kb = RFC.keyBindingPayload, laKb = new Date(kb.iat * 1000).toISOString(); const br = 'sdjwt-presentation/rfc9901.valid', bri = 'sdjwt-presentation/rfc9901-issued.valid';
    valid(br, A, 'the presentation of RFC 9901 Section 5.2 (ES256, the issuer key of Appendix A.5) with its Key Binding JWT, judged at the time of that JWT with its audience and nonce', srcRfc, { sdJwt: RFC.presentation, issuerKey: RFC.issuerJwk, issuerAlg: 'ES256', audience: kb.aud, nonce: kb.nonce, now: laKb }, { exercises: SK, levels: AP });
    valid(bri, A, 'the SD-JWT of RFC 9901 Section 5.1 as issued, every disclosure, no key binding (the verifier does not require one)', srcRfc, { sdJwt: RFC.sdJwt, issuerKey: RFC.issuerJwk, issuerAlg: 'ES256', now: laKb, requireKeyBinding: false }, { exercises: SK, levels: AP });
    inv('sdjwt-presentation/rfc9901.kb-audience', 'the same presentation shown to another verifier', br, { op: 'set', path: ['audience'], value: 'https://other.example' }, 'sdjwt.kb-audience');
    inv('sdjwt-presentation/rfc9901.kb-nonce', 'the verifier gave another nonce (a replay)', br, { op: 'set', path: ['nonce'], value: 'another-nonce' }, 'sdjwt.kb-nonce');
    inv('sdjwt-presentation/rfc9901.kb-freshness', 'the verifier clock is an hour after the key binding JWT was made', br, { op: 'set', path: ['now'], value: new Date((kb.iat + 3600) * 1000).toISOString() }, 'sdjwt.kb-freshness');
    inv('sdjwt-presentation/rfc9901.kb-context', 'the verifier gives no audience: a key binding cannot be judged, and the presentation is refused rather than taken on trust', br, { op: 'remove', path: ['audience'] }, 'sdjwt.kb-context');
    inv('sdjwt-presentation/rfc9901.issuer', 'the verifier expects another issuer', br, { op: 'add', path: ['expectedIssuer'], value: 'https://other-issuer.example' }, 'sdjwt.issuer');
    inv('sdjwt-presentation/rfc9901.key', 'the issuer key given is an RSA JWK, which this verifier does not take', br, { op: 'set', path: ['issuerKey'], value: { kty: 'RSA', n: 'AQAB', e: 'AQAB' } }, 'sdjwt.key');
    inv('sdjwt-presentation/rfc9901.signature', 'the issuer key given is the holder key of the example (cnf.jwk): the issuer signature does not verify with it', br, { op: 'set', path: ['issuerKey'], value: RFC.processedPayload.cnf.jwk }, 'sdjwt.signature');
    inv('sdjwt-presentation/rfc9901.typ', 'the verifier expects another explicit type', br, { op: 'add', path: ['expectedTyp'], value: 'other+sd-jwt' }, 'sdjwt.typ');
    inv('sdjwt-presentation/rfc9901.form-clock', 'the verifier clock is not a time', br, { op: 'set', path: ['now'], value: 'yesterday' }, 'sdjwt.form');
    inv('sdjwt-presentation/rfc9901.form', 'the token has no ~ at all (not an SD-JWT)', br, { op: 'set', path: ['sdJwt'], value: RFC.presentation.split('~')[0] }, 'sdjwt.form');
    inv('sdjwt-presentation/rfc9901.kb-required', 'the SD-JWT as issued, no key binding, shown to a verifier that requires one', br, { op: 'set', path: ['sdJwt'], value: RFC.sdJwt }, 'sdjwt.kb-required');
    const pr = RFC.presentation.split('~'); const kbR = pr.pop();
    inv('sdjwt-presentation/rfc9901.kb-sd-hash', 'a disclosure taken out after the key binding JWT was signed', br, { op: 'set', path: ['sdJwt'], value: [...pr.slice(0, 2), ...pr.slice(3), kbR].join('~') }, 'sdjwt.kb-sd-hash');
    const pi = RFC.sdJwt.split('~');
    inv('sdjwt-presentation/rfc9901-issued.disclosure-twice', 'the same disclosure given twice', bri, { op: 'set', path: ['sdJwt'], value: [pi[0], pi[1], pi[1], ...pi.slice(2)].join('~') }, 'sdjwt.disclosure-twice');
    inv('sdjwt-presentation/rfc9901-issued.form-empty', 'an empty disclosure between two ~', bri, { op: 'set', path: ['sdJwt'], value: [pi[0], '', ...pi.slice(1)].join('~') }, 'sdjwt.form');
    { const c = JSON.parse(Buffer.from(pi[1], 'base64url').toString('utf8')); c[2] = String(c[2]) + 'x'; const schimbat = Buffer.from(JSON.stringify(c)).toString('base64url');
      inv('sdjwt-presentation/rfc9901-issued.unreferenced', 'the value of the first disclosure changed: its digest is in no _sd', bri, { op: 'set', path: ['sdJwt'], value: [pi[0], schimbat, ...pi.slice(2)].join('~') }, 'sdjwt.unreferenced'); }
    // ours: AERE keys (EdDSA and ML-DSA-65), and the forged siblings only a key holder can make
    const srcA = 'producers (sdjwt.mjs: issueSdJwt, presentSdJwt), three hybrid key pairs made and discarded at generation';
    const bo = 'sdjwt-presentation/aere.valid', bom = 'sdjwt-presentation/aere-ml-dsa-65.valid', bi = 'sdjwt-presentation/aere-issued.valid';
    const intrareA = (sdJwt, o = {}) => ({ sdJwt, issuerKey: X.issuerJwk, issuerAlg: 'EdDSA', audience: X.audience, nonce: X.nonce, now: X.now, expectedIssuer: X.issuer, ...o });
    valid(bo, A, 'an SD-JWT issued with AERE keys (EdDSA), judged with the Ed25519 half given as a plain JWK (classical interoperation: the verdict is not post-quantum): two of three disclosable claims and one list element shown, two decoy digests, a key binding JWT for this verifier', srcA, intrareA(X.direct), { exercises: SK, levels: AP });
    valid(bom, A, 'the same credential, issuer and holder keys ML-DSA-65 (RFC 9964, JWK type AKP)', srcA, intrareA(X.directMlDsa, { issuerKey: X.issuerJwkMlDsa, issuerAlg: 'ML-DSA-65' }), { exercises: SK, levels: AP });
    valid(bi, A, 'the same SD-JWT as issued (every disclosure, no key binding), judged by a verifier that does not require key binding', srcA, { sdJwt: X.issued, issuerKey: X.issuerJwk, issuerAlg: 'EdDSA', now: X.now, requireKeyBinding: false }, { exercises: SK, levels: AP });
    const F = X.forged;
    prod('sdjwt-presentation/aere.signature-kb', 'the key binding JWT is signed by another key than cnf.jwk', bo, F.kbStranger, 'sdjwt.signature', 'a stranger made the key binding JWT with its own key over the holder\'s SD-JWT');
    prod('sdjwt-presentation/aere.kb-claims', 'the key binding JWT carries no nonce', bo, F.kbNoNonce, 'sdjwt.kb-claims', 'the holder signed a key binding JWT without the nonce claim');
    prod('sdjwt-presentation/aere.typ-kb', 'the key binding JWT is typed JWT, not kb+jwt', bo, F.kbTypJwt, 'sdjwt.typ', 'the holder signed the key binding JWT with typ JWT');
    prod('sdjwt-presentation/aere.kb-freshness-exp', 'the key binding JWT carries an exp that has passed', bo, F.kbExpired, 'sdjwt.kb-freshness', 'the holder signed a key binding JWT with exp in the past');
    prod('sdjwt-presentation/aere.kb-cnf', 'the issuer-signed JWT names no holder key, and a key binding JWT is attached anyway', bo, F.kbNoCnf, 'sdjwt.kb-cnf', 'the issuer signed a JWT without cnf; a key binding JWT was attached to it');
    prod('sdjwt-presentation/aere.time-expired', 'the credential expired a second before the verifier clock', bo, F.expired, 'sdjwt.time', 'the issuer issued the same claims with exp in the past, the holder presented them');
    prod('sdjwt-presentation/aere.time-not-yet', 'the credential is not valid for another hour (nbf ahead of the clock by more than the skew)', bo, F.notYet, 'sdjwt.time', 'the issuer issued the same claims with nbf an hour ahead, the holder presented them');
    prod('sdjwt-presentation/aere-issued.digest-twice', 'the issuer signed the same digest twice in _sd', bi, F.digestTwice, 'sdjwt.digest-twice', 'the issuer signed a payload whose _sd repeats a digest');
    prod('sdjwt-presentation/aere-issued.sd-alg-nested', 'the issuer signed an _sd_alg below the top level (RFC 9901 Section 4.1.1 forbids it)', bi, F.nestedSdAlg, 'sdjwt.sd-alg', 'the issuer signed a payload with _sd_alg inside a nested object');
    prod('sdjwt-presentation/aere-issued.sd-alg', 'the issuer signed _sd_alg sha-384, which this verifier does not understand', bi, F.sdAlg384, 'sdjwt.sd-alg', 'the issuer signed a payload with _sd_alg sha-384');
    prod('sdjwt-presentation/aere-issued.disclosure-name', 'a disclosure named _sd, signed for by the issuer', bi, F.disclosureNamedSd, 'sdjwt.disclosure-name', 'the issuer put in _sd the digest of a disclosure named _sd');
    prod('sdjwt-presentation/aere-issued.disclosure-name-proto', 'a plain claim named __proto__, signed by the issuer', bi, F.protoClaim, 'sdjwt.disclosure-name', 'the issuer signed a payload with a claim named __proto__');
    prod('sdjwt-presentation/aere-issued.claim-conflict', 'a disclosure that would overwrite a claim the payload has in the clear', bi, F.claimConflict, 'sdjwt.claim-conflict', 'the issuer signed a plain claim role and the digest of a disclosure named role');
    prod('sdjwt-presentation/aere-issued.crit', 'the issuer-signed JWT carries a crit header parameter', bi, F.crit, 'sdjwt.crit', 'the issuer signed the header with crit [b64] and b64 false');
    prod('sdjwt-presentation/aere-issued.typ', 'the issuer-signed JWT is typed JWT, not an explicit SD-JWT type', bi, F.typJwt, 'sdjwt.typ', 'the issuer signed the header with typ JWT');
    prod('sdjwt-presentation/aere-issued.key-confusion', 'the header says ES256 and the signature was made with the Ed25519 key (algorithm confusion)', bi, F.algConfusion, 'sdjwt.key', 'the issuer signed with its Ed25519 key under an ES256 header');
    prod('sdjwt-presentation/aere-issued.alg-none', 'alg none, no signature', bi, F.algNone, 'sdjwt.alg', 'the payload re-encoded under an alg none header with an empty signature');
    prod('sdjwt-presentation/aere-issued.time-no-exp', 'the issuer-signed JWT has no exp, and the verifier requires one', bi, F.noExp, 'sdjwt.time', 'the issuer signed a payload without exp');
    prod('sdjwt-presentation/aere-issued.disclosure-form', 'a disclosure that is a one-element list', bi, F.disclosureOneElement, 'sdjwt.disclosure-form', 'the issuer signed the digest of a disclosure that is [salt] alone');
    prod('sdjwt-presentation/aere-issued.disclosure-form-not-json', 'a disclosure that is base64url of text that is not JSON', bi, F.disclosureNotJson, 'sdjwt.disclosure-form', 'the issuer signed the digest of a disclosure whose bytes are not JSON');
    prod('sdjwt-presentation/aere-issued.disclosure-form-sd', '_sd is a string, not a list of digests', bi, F.sdNotList, 'sdjwt.disclosure-form', 'the issuer signed a payload whose _sd is a string');
    inv('sdjwt-presentation/aere-issued.time-years-later', 'the verifier clock is years later: the credential has expired', bi, { op: 'set', path: ['now'], value: X.muchLater }, 'sdjwt.time');
    // 2026-10-19 (AIP-25 C1, D-535): the same issuer keys given the way an AERE identity publishes them ({alg, ed25519, mldsa65}, the output
    // of `identity-cli.mjs pub`), rebuilt from the two public JWKs of the fresh source (the SPKI of a key is canonical, so this is the object of
    // that identity). Against hybrid keys the ML-DSA-65 half is judged; the Ed25519 half only when the verifier asks for it (classicalHalf)
    const spki = (jwk) => crypto.createPublicKey({ key: jwk, format: 'jwk' }).export({ type: 'spki', format: 'der' }).toString('base64');
    const aerePub = { alg: 'ed25519+ml-dsa-65', ed25519: spki(X.issuerJwk), mldsa65: spki(X.issuerJwkMlDsa) };
    const bh = 'sdjwt-presentation/aere-hybrid-keys.valid', bhc = 'sdjwt-presentation/aere-hybrid-keys-classical.valid';
    const intrareH = (sdJwt, o = {}) => ({ sdJwt, issuerKey: aerePub, audience: X.audience, nonce: X.nonce, now: X.now, expectedIssuer: X.issuer, ...o });
    valid(bh, A, 'the credential signed with the ML-DSA-65 half (issuer and holder), judged against the issuer\'s AERE hybrid keys ({alg, ed25519, mldsa65}) with no algorithm named: the ML-DSA-65 half is the one judged', srcA, intrareH(X.directMlDsa), { exercises: SK, levels: AP });
    inv('sdjwt-presentation/aere-hybrid-keys.hybrid-half', 'a credential signed with the Ed25519 half of the same AERE identity alone, against its hybrid keys, by a verifier that asks for nothing (what a holder of the classical key alone can make)', bh, { op: 'set', path: ['sdJwt'], value: X.direct }, 'sdjwt.hybrid-half');
    inv('sdjwt-presentation/aere-hybrid-keys.hybrid-half-named', 'the verifier names EdDSA for the AERE hybrid keys without asking for the classical half (classicalHalf)', bh, { op: 'add', path: ['issuerAlg'], value: 'EdDSA' }, 'sdjwt.hybrid-half');
    valid(bhc, A, 'the credential signed with the Ed25519 half alone, against the AERE hybrid keys, by a verifier that asks for the classical half (classicalHalf): VALID, and the verdict says it is not post-quantum', srcA, intrareH(X.direct, { classicalHalf: true }), { exercises: SK, levels: AP });
    inv('sdjwt-presentation/aere-hybrid-keys-classical.hybrid-half', 'the same, the verifier no longer asking for the classical half', bhc, { op: 'remove', path: ['classicalHalf'] }, 'sdjwt.hybrid-half');
    // @sd-jwt/core (openwallet-foundation-labs/identity-common-ts), from the interop fixtures: its tokens, with its public test keys
    const srcIo = `@sd-jwt/core ${IO.biblioteci['@sd-jwt/core']} with jose ${IO.biblioteci.jose} (interop/fixturi-interop-sdjwt.json of the identity component, generated ${IO.generat.slice(0, 10)}; its test keys made and discarded at generation)`;
    const laIo = new Date(IO.ceasVerificare * 1000).toISOString();
    const intrareIo = (c) => ({ sdJwt: c.prezentare, issuerKey: c.issuerJwk, issuerAlg: c.alg, audience: IO.audience, nonce: IO.nonce, now: laIo, ...(c.optiuni || {}) });
    const cazIo = (re) => { const c = IO.cazuri.find((x) => re.test(x.nume)); if (!c) throw new Error('the interop fixtures have no case ' + re); return c; };
    const bioE = 'sdjwt-presentation/sd-jwt-core.valid';
    for (const [alg, id, titlu] of [['EdDSA', bioE, 'an SD-JWT issued and presented by @sd-jwt/core (EdDSA): nested disclosures (address.locality), a list element, two decoys, a key binding JWT; the token carries no typ, so the verifier takes any (expectedTyp null)'], ['ES256', 'sdjwt-presentation/sd-jwt-core-es256.valid', 'the same from @sd-jwt/core with ES256 (P-256) keys'], ['ML-DSA-65', 'sdjwt-presentation/sd-jwt-core-ml-dsa-65.valid', 'the same from @sd-jwt/core with ML-DSA-65 keys (RFC 9964)']]) {
      const c = cazIo(new RegExp('^' + alg + ': prezentare @sd-jwt/core cu dezvaluiri imbricate')); valid(id, A, titlu, srcIo, intrareIo(c), { exercises: SK, levels: AP }); }
    { const c = cazIo(/typ example\+sd-jwt/); valid('sdjwt-presentation/sd-jwt-core-typed.valid', A, 'an SD-JWT from @sd-jwt/core issued with typ example+sd-jwt, taken by the default type of the verifier', srcIo, intrareIo(c), { exercises: SK, levels: AP }); }
    inv('sdjwt-presentation/sd-jwt-core.typ', 'the untyped token of @sd-jwt/core under the default type of the verifier (an explicit ...+sd-jwt is required)', bioE, { op: 'remove', path: ['expectedTyp'] }, 'sdjwt.typ');
    const negIo = (id, titlu, re, r, nota) => { const c = cazIo(re); prod(id, titlu, bioE, c.prezentare, r, nota); };
    negIo('sdjwt-presentation/sd-jwt-core.unreferenced', 'the value of a disclosure of @sd-jwt/core changed', /^NEGATIV: dezvaluirea age_over_18 cu valoarea schimbata/, 'sdjwt.unreferenced', 'a disclosure of the @sd-jwt/core token with its value changed (no key binding in that presentation)');
    negIo('sdjwt-presentation/sd-jwt-core.kb-audience', 'presented by @sd-jwt/core for another audience', /^NEGATIV: KB pentru alt aud/, 'sdjwt.kb-audience', '@sd-jwt/core presented the token with a key binding JWT for https://other.example');
    negIo('sdjwt-presentation/sd-jwt-core.alg', 'the @sd-jwt/core payload under alg none', /^NEGATIV: alg none/, 'sdjwt.alg', 'the issuer-signed payload of @sd-jwt/core re-encoded under alg none');
    negIo('sdjwt-presentation/sd-jwt-core.digest-twice', 'the @sd-jwt/core payload with a digest repeated in _sd, signed again by its issuer key', /^NEGATIV: acelasi digest de doua ori/, 'sdjwt.digest-twice', 'the @sd-jwt/core issuer key signed its payload with the first digest of _sd repeated');
    negIo('sdjwt-presentation/sd-jwt-core.signature-kb', 'presented by @sd-jwt/core with a key binding JWT signed by another key than cnf.jwk', /^NEGATIV: KB semnat de alta cheie/, 'sdjwt.signature', '@sd-jwt/core presented the token with a key binding JWT of another key');
    negIo('sdjwt-presentation/sd-jwt-core.kb-sd-hash', 'a disclosure removed from the @sd-jwt/core presentation after key binding', /^NEGATIV: o dezvaluire scoasa/, 'sdjwt.kb-sd-hash', 'a disclosure taken out of the @sd-jwt/core presentation after its key binding JWT was signed');
    { const c = cazIo(/_sd_alg sha-384/); prod('sdjwt-presentation/sd-jwt-core.sd-alg', 'a token @sd-jwt/core issued with _sd_alg sha-384, which this verifier does not understand', bioE, c.prezentare, 'sdjwt.sd-alg', '@sd-jwt/core issued and presented the same claims with hashAlg sha-384 (another issuer key of its own)', { issuerKey: c.issuerJwk }); } }
  // (L) an SD-JWT VC presentation (draft-ietf-oauth-sd-jwt-vc with the Token Status List; 2026-10-18): ours with AERE keys and its status
  // lists, and the credentials and lists @sd-jwt/sd-jwt-vc and @owf/token-status-list produced (the interop fixtures). No vector here EXPECTS
  // a rule of sdjwt: the profile imports sdjwt.mjs from its real file, so a planted copy of sdjwt is not reached through this artifact
  { const VK = Object.keys(HARTA).filter((r) => r.startsWith('sdjwt.') || r.startsWith('sdjwtvc.')); const A = 'sdjwt-vc-presentation'; const X = P.sdjwtvc; const IO = citeste(FIX.interopVc);
    const AP = { authenticity: 'PASSED' }, NI = { integrity: 'NOT_MEASURED' }, OPR = { authenticity: 'NOT_MEASURED' };
    const inv = (id, titlu, baza, op, r) => invalid(id, titlu, baza, op, [r], { levels: OPR });
    const prod = (id, titlu, baza, sdJwt, r, nota, extra = {}) => { const b = V.find((x) => x.id === baza); if (!b) throw new Error('no base ' + baza); const input = curat({ ...clona(b.input), sdJwt, ...extra }); invalid(id, titlu, baza, null, [r], { levels: OPR, producer: { note: nota, input, changed: schimbate(b.input, input) } }); };
    const srcA = 'producers (sdjwt-vc.mjs: issueSdJwtVc, presentSdJwtVc, issueStatusListJwt), three hybrid key pairs made and discarded at generation';
    const intrare = (sdJwt, o = {}) => curat({ sdJwt, issuerKey: X.issuerJwk, issuerAlg: 'EdDSA', audience: X.audience, nonce: X.nonce, now: X.now, expectedIssuer: X.issuer, expectedVct: X.vct, statusListJwt: X.lists.clean, ...o });
    const bv = 'sdjwt-vc-presentation/aere-pid.valid';
    valid(bv, A, `an SD-JWT VC issued with AERE keys (EdDSA; vct ${X.vct}, typ dc+sd-jwt, a status_list reference), three claims shown, judged with the issuer's Status List Token (all VALID)`, srcA, intrare(X.direct), { exercises: VK, levels: AP });
    valid('sdjwt-vc-presentation/aere-pid-ml-dsa-65.valid', A, 'the same credential and its status list, issuer and holder ML-DSA-65', srcA, intrare(X.directMlDsa, { issuerKey: X.issuerJwkMlDsa, issuerAlg: 'ML-DSA-65', statusListJwt: X.lists.mlDsa }), { exercises: VK, levels: AP });
    valid('sdjwt-vc-presentation/aere-no-status.valid', A, 'a credential that names no status, judged without a list', srcA, intrare(X.noStatus, { statusListJwt: undefined }), { exercises: VK, levels: AP });
    valid('sdjwt-vc-presentation/aere-pid-status-waived.partial', A, 'the same credential without its list, the verifier waiving the status (requireStatus false): nothing fails, the status it names was not judged, so it is not VALID', srcA, intrare(X.direct, { statusListJwt: undefined, requireStatus: false }), { exercises: VK, verdict: 'PARTIAL', levels: { ...AP, ...NI } });
    { const op = { op: 'set', path: ['statusListJwt'], value: X.lists.eightBits }; valid('sdjwt-vc-presentation/aere-pid-8-bits.valid', A, 'the same credential with a status list of 8 bits per entry (all VALID)', srcA, aplica(V.find((x) => x.id === bv).input, op), { exercises: VK, levels: AP, base: bv, mutation: op }); }
    inv('sdjwt-vc-presentation/aere-pid.vct-expected', 'the verifier names no credential type it expects', bv, { op: 'remove', path: ['expectedVct'] }, 'sdjwtvc.vct-expected');
    inv('sdjwt-vc-presentation/aere-pid.vct-mismatch', 'the verifier expects another credential type', bv, { op: 'set', path: ['expectedVct'], value: 'urn:eudi:pid:2' }, 'sdjwtvc.vct-mismatch');
    inv('sdjwt-vc-presentation/aere-pid.status-revoked', 'the issuer\'s list has status 1 (INVALID) at the credential\'s index', bv, { op: 'set', path: ['statusListJwt'], value: X.lists.revoked }, 'sdjwtvc.status-revoked');
    inv('sdjwt-vc-presentation/aere-pid.status-suspended', 'the issuer\'s list, 2 bits per entry, has status 2 (SUSPENDED) at the index', bv, { op: 'set', path: ['statusListJwt'], value: X.lists.suspended }, 'sdjwtvc.status-revoked');
    inv('sdjwt-vc-presentation/aere-pid.status-list-other-uri', 'the list handed was published for another uri (sub)', bv, { op: 'set', path: ['statusListJwt'], value: X.lists.otherUri }, 'sdjwtvc.status-list');
    inv('sdjwt-vc-presentation/aere-pid.status-list-expired', 'the list handed expired before the verifier clock', bv, { op: 'set', path: ['statusListJwt'], value: X.lists.expired }, 'sdjwtvc.status-list');
    inv('sdjwt-vc-presentation/aere-pid.status-list-stranger', 'the list handed is signed by another key than the issuer\'s', bv, { op: 'set', path: ['statusListJwt'], value: X.lists.stranger }, 'sdjwtvc.status-list');
    inv('sdjwt-vc-presentation/aere-pid.status-list-typ', 'the list handed is typed JWT, not statuslist+jwt', bv, { op: 'set', path: ['statusListJwt'], value: X.lists.typJwt }, 'sdjwtvc.status-list');
    inv('sdjwt-vc-presentation/aere-pid.status-list-no-iat', 'the list handed has no iat', bv, { op: 'set', path: ['statusListJwt'], value: X.lists.noIat }, 'sdjwtvc.status-list');
    inv('sdjwt-vc-presentation/aere-pid.status-index', 'the list handed is shorter than the index the credential names', bv, { op: 'set', path: ['statusListJwt'], value: X.lists.short }, 'sdjwtvc.status-index');
    inv('sdjwt-vc-presentation/aere-pid.status-unjudged', 'no list handed, and the verifier did not waive the status', bv, { op: 'remove', path: ['statusListJwt'] }, 'sdjwtvc.status-unjudged');
    const F = X.forged;
    prod('sdjwt-vc-presentation/aere-pid.vct', 'a credential typed dc+sd-jwt with no vct at all', bv, F.noVct, 'sdjwtvc.vct', 'the issuer signed an SD-JWT typed dc+sd-jwt without vct; the holder presented it');
    prod('sdjwt-vc-presentation/aere-pid.disclosed-protected', 'the status claim made selectively disclosable, and disclosed', bv, F.statusDisclosed, 'sdjwtvc.disclosed-protected', 'the issuer put status behind a disclosure (no key binding in this token)', { requireKeyBinding: false });
    prod('sdjwt-vc-presentation/aere-pid.form-idx', 'a status reference with a negative index', bv, F.statusIdxNegative, 'sdjwtvc.form', 'the issuer signed status.status_list.idx -1 (no key binding in this token)', { requireKeyBinding: false });
    prod('sdjwt-vc-presentation/aere-pid.form-status', 'a status claim that is a string', bv, F.statusNotObject, 'sdjwtvc.form', 'the issuer signed status "revoked" (no key binding in this token)', { requireKeyBinding: false });
    prod('sdjwt-vc-presentation/aere-pid.form-integrity', 'a vct#integrity that is a number', bv, F.vctIntegrityNumber, 'sdjwtvc.form', 'the issuer signed vct#integrity 7 (no key binding in this token)', { requireKeyBinding: false });
    // @sd-jwt/sd-jwt-vc and @owf/token-status-list, from the interop fixtures
    const srcIo = `@sd-jwt/sd-jwt-vc ${IO.biblioteci['@sd-jwt/sd-jwt-vc']} and @owf/token-status-list ${IO.biblioteci['@owf/token-status-list']} with jose ${IO.biblioteci.jose} (interop/fixturi-interop-sdjwt-vc.json of the identity component, generated ${IO.generat.slice(0, 10)}; their test keys made and discarded at generation)`;
    const laIo = new Date(IO.ceasVerificare * 1000).toISOString();
    const intrareIo = (c) => curat({ sdJwt: c.prezentare, issuerKey: c.issuerJwk, issuerAlg: c.alg, audience: IO.audience, nonce: IO.nonce, now: laIo, expectedVct: c.expectedVct, statusListJwt: c.statusListJwt, ...(c.optiuni || {}) });
    const cazIo = (re) => { const c = IO.cazuri.find((x) => re.test(x.nume)); if (!c) throw new Error('the VC interop fixtures have no case ' + re); return c; };
    const bvE = 'sdjwt-vc-presentation/sd-jwt-vc.valid';
    for (const [alg, id, titlu] of [['EdDSA', bvE, 'an SD-JWT VC issued and presented by @sd-jwt/sd-jwt-vc (EdDSA; typ dc+sd-jwt, vct urn:eudi:pid:1, a status_list reference) with the Status List Token of @owf/token-status-list (all VALID)'], ['ES256', 'sdjwt-vc-presentation/sd-jwt-vc-es256.valid', 'the same with ES256 keys'], ['ML-DSA-65', 'sdjwt-vc-presentation/sd-jwt-vc-ml-dsa-65.valid', 'the same with ML-DSA-65 keys']]) {
      const c = cazIo(new RegExp('^' + alg + ': SD-JWT VC @sd-jwt/sd-jwt-vc')); valid(id, A, titlu, srcIo, intrareIo(c), { exercises: VK, levels: AP }); }
    { const c = cazIo(/^lista LOR pe 8 biti/); valid('sdjwt-vc-presentation/sd-jwt-vc-8-bits.valid', A, 'the same credential with the 8-bit list of @owf/token-status-list', srcIo, intrareIo(c), { exercises: VK, levels: AP }); }
    { const c = cazIo(/^fara lista, la noi cu requireStatus:false/); valid('sdjwt-vc-presentation/sd-jwt-vc-status-waived.partial', A, 'the @sd-jwt/sd-jwt-vc credential without its list, the status waived: not judged, so not VALID', srcIo, intrareIo(c), { exercises: VK, verdict: 'PARTIAL', levels: { ...AP, ...NI } }); }
    const negIo = (id, titlu, re, r, nota) => { const c = cazIo(re); const b = V.find((x) => x.id === bvE); const input = intrareIo(c); invalid(id, titlu, bvE, null, [r], { levels: OPR, producer: { note: nota, input, changed: schimbate(b.input, input) } }); };
    negIo('sdjwt-vc-presentation/sd-jwt-vc.status-revoked', 'the list of @owf/token-status-list with status 1 at the index', /^NEGATIV: lista LOR cu indexul 5 = 1/, 'sdjwtvc.status-revoked', '@owf/token-status-list wrote the list with INVALID at the credential\'s index');
    negIo('sdjwt-vc-presentation/sd-jwt-vc.status-suspended', 'the 2-bit list of @owf/token-status-list with status 2 at the index', /^NEGATIV: lista LOR pe 2 biti/, 'sdjwtvc.status-revoked', '@owf/token-status-list wrote a 2-bit list with SUSPENDED at the credential\'s index');
    negIo('sdjwt-vc-presentation/sd-jwt-vc.status-list-other-uri', 'the list of @owf/token-status-list published for another uri', /^NEGATIV: lista LOR pentru ALT uri/, 'sdjwtvc.status-list', '@owf/token-status-list wrote the list with another sub');
    negIo('sdjwt-vc-presentation/sd-jwt-vc.status-list-expired', 'the list of @owf/token-status-list, expired', /^NEGATIV: lista LOR expirata/, 'sdjwtvc.status-list', '@owf/token-status-list wrote the list with exp before the verifier clock');
    negIo('sdjwt-vc-presentation/sd-jwt-vc.vct-mismatch', 'the verifier expects another credential type than the @sd-jwt/sd-jwt-vc credential carries', /^NEGATIV: verificatorul asteapta alt vct/, 'sdjwtvc.vct-mismatch', 'the same credential and list, the verifier expecting urn:eudi:pid:2');
    negIo('sdjwt-vc-presentation/sd-jwt-vc.status-unjudged', 'the @sd-jwt/sd-jwt-vc credential without its list, the status not waived', /^NEGATIV: fara lista, la noi implicit/, 'sdjwtvc.status-unjudged', 'the same credential, no list handed'); }
  // (M) the Travel Rule between VASPs (2026-10-18): the beneficiary's KEM key binding judged by the originator, the sealed message judged by
  // the beneficiary (with its own KEM key pair, which decrypts), the receipt judged by the originator. The header checks of a message are all
  // made and named; at any refusal among them the message is not opened, so with only authenticity refused, integrity is not reached. A
  // binding and a receipt have no second phase: their integrity is judged whenever the verifier could read them
  { const X = P.travelRule; const AP = { authenticity: 'PASSED' }, NI = { integrity: 'NOT_MEASURED' }, OPRIT = { authenticity: 'NOT_MEASURED' }; const F = X.forged, PR = X.presentations;
    const reg = (pre) => Object.keys(HARTA).filter((r) => pre.some((p) => r.startsWith('travelrule.' + p)));
    const TB = reg(['binding-', 'vasp-']), TM = reg(['message-', 'replay', 'kem-', 'ciphertext', 'vasp-']), TRc = reg(['receipt-']);
    const schimba = (c) => (c[0] === 'A' ? 'B' : 'A') + c.slice(1);
    const src = 'producers (travel-rule.mjs: bindKemKeys, acceptBeneficiary, sealMessage, openMessage, acknowledge; identity.mjs: issueCredential, createStatusList, present), six hybrid key pairs made and discarded at generation, two KEM key pairs made at generation (the beneficiary\'s kept whole in the vectors: it is what opens the message)';
    const prod = (id, titlu, baza, camp, val, r, nota, levels = {}) => { const b = V.find((x) => x.id === baza); if (!b) throw new Error('no base ' + baza); const input = clona(b.input); input[camp] = val; invalid(id, titlu, baza, null, r, { levels, producer: { note: nota, input, changed: [[camp]] } }); };
    // the binding, judged by the originator
    const bb = 'travel-rule-binding/beneficiary.valid';
    valid(bb, 'travel-rule-binding', 'the beneficiary\'s KEM keys (X25519 and ML-KEM-768) bound to its identity, signed, with a presentation of its VASP credential from the registry the originator trusts, made for the originator with its nonce; the originator brings its id, its nonce, its clock, the registry and the registry\'s current status list', src,
      { binding: X.binding, presentation: X.bindingPresentation, registries: X.registries, originatorId: X.ids.originator, nonce: X.nonce, now: X.now, statusLists: [X.list] }, { exercises: TB, levels: AP });
    const b = (nume, titlu, op, r, o = {}) => invalid('travel-rule-binding/beneficiary.' + nume, titlu, bb, op, r, o);
    b('binding-form', 'the binding is of another kind', { op: 'set', path: ['binding', 'statement', 'kind'], value: 'aere-travel-rule-message' }, ['travelrule.binding-form'], { levels: OPRIT });
    b('binding-form-null', 'the binding is the JSON value null', { op: 'set', path: ['binding'], value: null }, ['travelrule.binding-form'], { levels: OPRIT });
    b('binding-signature', 'the Ed25519 half of the binding signature has one character changed', { op: 'set', path: ['binding', 'signature', 'ed25519'], value: schimba(X.binding.signature.ed25519) }, ['travelrule.binding-signature']);
    b('binding-signature-ml-dsa', 'the ML-DSA-65 half of the binding signature has one character changed', { op: 'set', path: ['binding', 'signature', 'mldsa65'], value: schimba(X.binding.signature.mldsa65) }, ['travelrule.binding-signature']);
    b('vasp-presentation-audience', 'the beneficiary\'s VASP presentation was made for another originator', { op: 'set', path: ['presentation'], value: PR.beneficiary.otherAudience }, ['travelrule.vasp-presentation']);
    b('vasp-presentation-nonce', 'the beneficiary\'s VASP presentation carries another nonce than the originator gave (a replay)', { op: 'set', path: ['presentation'], value: PR.beneficiary.otherNonce }, ['travelrule.vasp-presentation']);
    b('vasp-presentation-registry', 'the originator trusts another registry than the one that issued the VASP credential', { op: 'set', path: ['registries'], value: X.otherRegistries }, ['travelrule.vasp-presentation']);
    b('vasp-presentation-untrusted-registry', 'the VASP credential was issued by a registry the originator does not trust, whose status list the originator does not hold either: the presentation is refused and the status is not judged', { op: 'set', path: ['presentation'], value: PR.beneficiary.untrustedRegistry }, ['travelrule.vasp-presentation', 'travelrule.vasp-status']);
    b('vasp-presentation-revoked', 'the registry revoked the beneficiary\'s VASP credential: the presentation is refused, and its status is not a clean one', { op: 'set', path: ['presentation'], value: PR.beneficiary.revoked }, ['travelrule.vasp-presentation', 'travelrule.vasp-status']);
    b('vasp-status', 'the originator holds no status list of the registry: the VASP status is not judged, which is a refusal, not "not revoked"', { op: 'set', path: ['statusLists'], value: [] }, ['travelrule.vasp-status']);
    b('vasp-identity', 'the KEM keys bound by one VASP, the VASP credential of another', { op: 'set', path: ['presentation'], value: PR.beneficiary.otherVasp }, ['travelrule.vasp-identity']);
    b('vasp-claim', 'a credential from the registry that says vasp: false', { op: 'set', path: ['presentation'], value: PR.beneficiary.notVasp }, ['travelrule.vasp-claim']);
    b('originator', 'the binding and the presentation shown to another originator (the presentation was made for the first)', { op: 'set', path: ['originatorId'], value: X.ids.other }, ['travelrule.vasp-presentation']);
    // found by the malformed-input row of this suite on 2026-10-18: without the originator's id or nonce the identity verifier leaves the
    // audience or the nonce of the VASP presentation unjudged, and the Travel Rule verifier accepted the beneficiary; it refuses since
    b('vasp-presentation-no-originator', 'the originator gives no id of its own: the audience of the VASP presentation is not judged, and the verifier refuses rather than accepting on trust', { op: 'remove', path: ['originatorId'] }, ['travelrule.vasp-presentation']);
    b('vasp-presentation-no-nonce', 'the originator gives no nonce: the nonce of the VASP presentation is not judged (a replay could not be seen), and the verifier refuses', { op: 'remove', path: ['nonce'] }, ['travelrule.vasp-presentation']);
    prod('travel-rule-binding/beneficiary.binding-id', 'a stranger\'s keys under the beneficiary\'s id, the binding signed by the stranger', bb, 'binding', F.bindingStrangerKeys, ['travelrule.binding-id'], 'a stranger wrote the beneficiary\'s id beside its own keys and signed the binding with them (the beneficiary\'s own presentation is shown with it)');
    prod('travel-rule-binding/beneficiary.binding-window', 'the binding expired a minute before the originator\'s clock', bb, 'binding', F.bindingExpired, ['travelrule.binding-window'], 'the beneficiary bound its KEM keys with validUntil in the past');
    prod('travel-rule-binding/beneficiary.binding-form-kem', 'the beneficiary signed a binding whose ml-kem-768 key is an x25519 key: the id and the signature hold, the KEM keys cannot be read', bb, 'binding', F.bindingKemNotKem, ['travelrule.binding-form'], 'the beneficiary put its X25519 key in the ML-KEM-768 field and signed the binding');
    // the message, judged by the beneficiary
    const bm = 'travel-rule-message/sealed.valid';
    valid(bm, 'travel-rule-message', 'the IVMS101 data sealed by the originator for the beneficiary (X25519 + ML-KEM-768, HKDF-SHA-256, AES-256-GCM; the transfer in the header, which is the additional authenticated data), signed, with the originator\'s VASP presentation for the beneficiary (nonce = the message id); the beneficiary brings its id, its KEM key pair, its clock, the registry, the status list and an empty replay store', src,
      { message: X.message, me: X.ids.beneficiary, kem: X.kem.beneficiary, registries: X.registries, now: X.now, statusLists: [X.list], seen: [] }, { exercises: TM, levels: AP });
    const m = (nume, titlu, op, r, o = {}) => invalid('travel-rule-message/sealed.' + nume, titlu, bm, op, r, o);
    m('message-form', 'the message is of another kind', { op: 'set', path: ['message', 'kind'], value: 'aere-travel-rule-receipt' }, ['travelrule.message-form'], { levels: OPRIT });
    m('message-form-null', 'the message is the JSON value null', { op: 'set', path: ['message'], value: null }, ['travelrule.message-form'], { levels: OPRIT });
    m('message-signature', 'the ML-DSA-65 half of the originator\'s signature has one character changed', { op: 'set', path: ['message', 'signature', 'mldsa65'], value: schimba(X.message.signature.mldsa65) }, ['travelrule.message-signature'], { levels: NI });
    m('message-signature-ed25519', 'the Ed25519 half of the originator\'s signature has one character changed', { op: 'set', path: ['message', 'signature', 'ed25519'], value: schimba(X.message.signature.ed25519) }, ['travelrule.message-signature'], { levels: NI });
    m('message-signature-ciphertext', 'one byte of the ciphertext changed: the originator\'s signature over the header and the ciphertext catches it before GCM would', { op: 'set', path: ['message', 'ciphertext'], value: F.ciphertextByte.ciphertext }, ['travelrule.message-signature'], { levels: NI });
    m('message-recipient-me', 'the message opened by another VASP: it is not addressed to it, and the originator\'s presentation was not made for it', { op: 'set', path: ['me'], value: X.ids.other }, ['travelrule.message-recipient', 'travelrule.vasp-presentation']);
    m('message-kem-keys', 'the beneficiary brings other KEM keys than the ones the message is sealed to', { op: 'set', path: ['kem'], value: X.kem.other }, ['travelrule.message-kem-keys']);
    m('message-freshness-clock', 'the beneficiary\'s clock is an hour later: the message is old, and so is the originator\'s presentation', { op: 'set', path: ['now'], value: X.later }, ['travelrule.message-freshness', 'travelrule.vasp-presentation']);
    m('replay-store', 'the beneficiary brings no replay store: nothing is opened', { op: 'remove', path: ['seen'] }, ['travelrule.replay-store']);
    m('replay', 'the message id is already in the replay store (the same message received before)', { op: 'set', path: ['seen'], value: [X.messageId] }, ['travelrule.replay']);
    m('vasp-presentation-audience', 'the originator\'s VASP presentation was made for another beneficiary', { op: 'set', path: ['message', 'fromPresentation'], value: PR.originator.otherAudience }, ['travelrule.vasp-presentation'], { levels: NI });
    m('vasp-presentation-nonce', 'the originator\'s VASP presentation carries another nonce than the message id', { op: 'set', path: ['message', 'fromPresentation'], value: PR.originator.otherNonce }, ['travelrule.vasp-presentation'], { levels: NI });
    m('vasp-presentation-registry', 'the beneficiary trusts another registry than the one that issued the originator\'s credential', { op: 'set', path: ['registries'], value: X.otherRegistries }, ['travelrule.vasp-presentation'], { levels: NI });
    m('vasp-presentation-untrusted-registry', 'the originator\'s VASP credential was issued by a registry the beneficiary does not trust, whose status list the beneficiary does not hold either: the presentation is refused and the status is not judged', { op: 'set', path: ['message', 'fromPresentation'], value: PR.originator.untrustedRegistry }, ['travelrule.vasp-presentation', 'travelrule.vasp-status']);
    m('vasp-presentation-revoked', 'the registry revoked the originator\'s VASP credential: the presentation is refused, and its status is not a clean one', { op: 'set', path: ['message', 'fromPresentation'], value: PR.originator.revoked }, ['travelrule.vasp-presentation', 'travelrule.vasp-status']);
    m('vasp-status', 'the beneficiary holds no status list of the registry: the originator\'s VASP status is not judged, which is a refusal', { op: 'set', path: ['statusLists'], value: [] }, ['travelrule.vasp-status']);
    m('vasp-identity', 'the message signed by one VASP, the VASP credential of another attached', { op: 'set', path: ['message', 'fromPresentation'], value: PR.originator.otherVasp }, ['travelrule.vasp-identity'], { levels: NI });
    m('vasp-claim', 'the originator attached a credential from the registry that says vasp: false', { op: 'set', path: ['message', 'fromPresentation'], value: PR.originator.notVasp }, ['travelrule.vasp-claim']);
    const pm = (nume, titlu, val, r, nota, levels) => prod('travel-rule-message/sealed.' + nume, titlu, bm, 'message', val, r, nota, levels);
    pm('message-id', 'a stranger\'s keys under the originator\'s id, the message signed by the stranger', F.strangerAsOriginator, ['travelrule.message-id'], 'a stranger wrote the originator\'s id beside its own keys and signed the message with them (the originator\'s own presentation is attached)', NI);
    pm('message-recipient', 'the header addresses the message to another VASP, signed again by the originator (the KEM keys and the presentation are still the beneficiary\'s)', F.forOtherVasp, ['travelrule.message-recipient'], 'the originator changed to.id to another VASP and signed the header again');
    pm('message-freshness', 'the header says the message was made 400 seconds before the beneficiary\'s clock, signed again by the originator (the allowed age is 300)', F.createdEarlier, ['travelrule.message-freshness'], 'the originator wrote createdAt 400 s earlier and signed the header again');
    pm('kem-alg', 'the encapsulation declares x25519 alone, signed again by the originator', F.kemAlg, ['travelrule.kem-alg'], 'the originator wrote kem.alg x25519 and signed the header again');
    pm('kem-open', 'the ML-KEM-768 ciphertext cut to 1000 bytes, signed again by the originator: the decapsulation does not open', F.kemCiphertextCut, ['travelrule.kem-open'], 'the originator truncated the ML-KEM ciphertext and signed the header again');
    pm('ciphertext', 'one byte of the ciphertext changed and the message signed again by the originator: GCM refuses', F.ciphertextByte, ['travelrule.ciphertext'], 'the originator flipped a bit of the ciphertext and signed the message again');
    pm('ciphertext-header', 'the amount in the header changed and the message signed again by the originator: the header is the additional authenticated data of the cipher and is in the key derivation', F.headerAmount, ['travelrule.ciphertext'], 'the originator wrote another amount in the signed header; the ciphertext was made under the first');
    // the receipt, judged by the originator
    const br = 'travel-rule-receipt/acknowledged.valid';
    valid(br, 'travel-rule-receipt', 'the beneficiary\'s signed receipt for the message (its id, the hash of its signed header and ciphertext, the hash of the clear text, accepted), judged by the originator with the message it sent and the beneficiary it accepted', src, { receipt: X.receipt, message: X.message, beneficiaryId: X.ids.beneficiary }, { exercises: TRc, levels: AP });
    const rc = (nume, titlu, op, r, o = {}) => invalid('travel-rule-receipt/acknowledged.' + nume, titlu, br, op, r, o);
    rc('receipt-form', 'the receipt is of another kind', { op: 'set', path: ['receipt', 'statement', 'kind'], value: 'aere-travel-rule-kem-binding' }, ['travelrule.receipt-form'], { levels: OPRIT });
    rc('receipt-form-null', 'the receipt is the JSON value null', { op: 'set', path: ['receipt'], value: null }, ['travelrule.receipt-form'], { levels: OPRIT });
    rc('receipt-from', 'a receipt for the same message signed by another VASP, not the beneficiary accepted', { op: 'set', path: ['receipt'], value: F.receiptByOther }, ['travelrule.receipt-from']);
    rc('receipt-from-id', 'the originator accepted another beneficiary than the one that signed the receipt', { op: 'set', path: ['beneficiaryId'], value: X.ids.other }, ['travelrule.receipt-from']);
    rc('receipt-signature', 'the ML-DSA-65 half of the receipt signature has one character changed', { op: 'set', path: ['receipt', 'signature', 'mldsa65'], value: schimba(X.receipt.signature.mldsa65) }, ['travelrule.receipt-signature']);
    rc('receipt-signature-ed25519', 'the Ed25519 half of the receipt signature has one character changed', { op: 'set', path: ['receipt', 'signature', 'ed25519'], value: schimba(X.receipt.signature.ed25519) }, ['travelrule.receipt-signature']);
    rc('receipt-message', 'the receipt is checked against a message with another id', { op: 'set', path: ['message', 'id'], value: 'urn:uuid:00000000-0000-4000-8000-000000000000' }, ['travelrule.receipt-message']);
    rc('receipt-message-hash', 'the receipt is checked against the same message with another amount in its header: the hash it names is not this message\'s', { op: 'set', path: ['message', 'transfer', 'amount'], value: '1' }, ['travelrule.receipt-message']); }
  // (N) compliance without surveillance (2026-10-18): a KYC credential shown to a verifier that brings its policy, its audience, its nonce, its
  // clock and the issuer's status list. An invalid presentation establishes no claim: every rule of the policy is reported not met as well
  { const X = P.compliance; const CK = Object.keys(HARTA).filter((r) => r.startsWith('compliance.')); const A = 'compliance-presentation'; const AP = { authenticity: 'PASSED' }, NI = { integrity: 'NOT_MEASURED' }; const PR = X.presentations;
    const src = 'producers (conformitate.mjs: checkCompliance, over identity.mjs: issueCredential, createStatusList, present), three hybrid key pairs made and discarded at generation';
    const intrare = (prez, o = {}) => ({ presentation: prez, policy: X.policy, audience: X.audience, nonce: X.nonce, now: X.now, statusLists: [X.list], ...o });
    const bc = 'compliance-presentation/kyc.valid'; const schimba = (c) => (c[0] === 'A' ? 'B' : 'A') + c.slice(1); const sg = X.direct.signature;
    valid(bc, A, 'a KYC credential: four of six disclosable claims shown (age_over_18, jurisdiction, kyc_level, kyc_provider), judged against a policy of four rules (equals, notIn, atLeast, in) by a verifier that brings its audience, its nonce, its clock and the issuer\'s current status list', src, intrare(X.direct), { exercises: CK, levels: AP });
    valid('compliance-presentation/kyc-status-waived.partial', A, 'the same presentation under a policy that waives the status (requireStatus false), with no status list handed: every rule holds, the status the credential names was not judged, so it is not VALID', src, intrare(X.direct, { policy: X.policyNoStatus, statusLists: [] }), { exercises: CK, verdict: 'PARTIAL', levels: { ...AP, ...NI } });
    const c = (nume, titlu, op, r, o = {}) => invalid('compliance-presentation/kyc.' + nume, titlu, bc, op, r, o);
    c('rule-claim-not-shown', 'the holder shows three claims and not kyc_level: the rule on it is not met', { op: 'set', path: ['presentation'], value: PR.fewerClaims }, ['compliance.rule']);
    c('rule-values', 'a credential of the same issuer whose claims break every rule: age_over_18 false, jurisdiction KP, kyc_level 1, an unknown provider', { op: 'set', path: ['presentation'], value: PR.valuesOutsidePolicy }, ['compliance.rule']);
    c('status', 'the verifier holds no status list of the issuer, and the policy requires the status judged', { op: 'set', path: ['statusLists'], value: [] }, ['compliance.status']);
    c('presentation-issuer', 'the credential is from an issuer the policy does not trust, whose status list the verifier does not hold either: the presentation is refused, the status is not judged, and no claim is established', { op: 'set', path: ['presentation'], value: PR.otherIssuer }, ['compliance.presentation', 'compliance.rule', 'compliance.status']);
    c('presentation-revoked', 'the issuer revoked the credential: the presentation is refused, its status is not a clean one, and it establishes no claim', { op: 'set', path: ['presentation'], value: PR.revoked }, ['compliance.presentation', 'compliance.status', 'compliance.rule']);
    c('presentation-audience', 'the presentation was made for this verifier and is judged by another', { op: 'set', path: ['audience'], value: 'https://other.example' }, ['compliance.presentation', 'compliance.rule']);
    c('presentation-nonce', 'the verifier gave another nonce (a replay)', { op: 'set', path: ['nonce'], value: 'n-other' }, ['compliance.presentation', 'compliance.rule']);
    c('presentation-freshness', 'the verifier\'s clock is an hour after the presentation was made (the policy allows 300 s)', { op: 'set', path: ['now'], value: X.later }, ['compliance.presentation', 'compliance.rule']);
    c('presentation-signature', 'the ML-DSA-65 half of the holder\'s signature has one character changed', { op: 'set', path: ['presentation', 'signature', 'mldsa65'], value: schimba(sg.mldsa65) }, ['compliance.presentation', 'compliance.rule']);
    c('presentation-disclosure-removed', 'a disclosure taken out after the holder signed for the list', { op: 'remove', path: ['presentation', 'disclosures', 0] }, ['compliance.presentation', 'compliance.rule']); }
  // (O) the operation log of a machine (2026-10-20, B7): the records its device key signed, judged with what the verifier brings (its clock and
  // the tolerance of it, the manufacturers it trusts, the recall list, the manufacturer's status records, its own readings of the anchors and of
  // the blocks, records of the machine it holds from elsewhere). The verifier makes every check of each record it reaches; the log is accepted
  // up to the first record a rule refuses. Every vector of this section is checked at derivation against the operation verifier itself
  { const X = P.deviceOperation; const A = 'device-operation-log'; const F = X.forged; const OK = Object.keys(HARTA).filter((r) => r.startsWith('operation.'));
    const AP = { authenticity: 'PASSED' }, OPRIT = { authenticity: 'NOT_MEASURED' }, NI = { integrity: 'NOT_MEASURED' }, NA = { authenticity: 'NOT_MEASURED' }, NN = { anchoring: 'NOT_MEASURED' };
    const src = 'producers (device operation: newLog, operationRecord, append, anchorEnvelope, signRecord, through its world lume-operation.mjs; device identity: manufacture, statusRecord; identity: createStatusList), three hybrid key pairs and three ML-DSA-65 device keys made and discarded at generation; the blocks are synthetic and the readings of anchors and blocks stand for the readings a verifier makes on a chain';
    const R = X.log.records, la = (i) => Date.parse(R[i].statement.at), sec = (ms) => Math.floor(ms / 1000); const schimba = (c) => (c[0] === 'A' ? 'B' : 'A') + c.slice(1);
    const bo = 'device-operation-log/six-records.valid', bt = 'device-operation-log/two-trusted-manufacturers.valid', bc = 'device-operation-log/clock-30s-behind.valid', br = 'device-operation-log/retired-after-rotation.partial';
    valid(bo, A, 'six records of one machine: three signed by its first key, the third rotating to a second key the same manufacturer certified for the same model and serial, three by the second key; every record names a block the verifier read, records 1 and 4 carry an anchor the verifier read on the chain; the verifier brings its clock, the manufacturer it trusts, the recall list and the manufacturer\'s status registry, read and empty', src, { log: X.log, ...X.options }, { exercises: OK, levels: AP });
    // one operation away from a log that is not refused: what it does to the verdict is what it was written for
    const din = (id, titlu, baza, op, verdict, levels = {}) => { const b = V.find((x) => x.id === baza); valid(id, A, titlu, src, aplica(b.input, op), { exercises: OK, verdict, levels: { ...b.expected.levels, ...levels }, base: baza, mutation: op }); };
    din('device-operation-log/beacon-unread.valid', 'the verifier did not read the block record 3 names: no lower bound from it, named, and the verdict stands', bo, { op: 'remove', path: ['beacons', 3] }, 'VALID');
    din(bc, 'the verifier\'s clock is 30 seconds behind the last record: inside the tolerance of its clock (60 s)', bo, { op: 'set', path: ['now'], value: new Date(la(5) - 30000).toISOString() }, 'VALID');
    din('device-operation-log/witness-30s-early.valid', 'the verifier read the anchor of record 1 thirty seconds before the time the record carries: inside the tolerance of its clock', bo, { op: 'set', path: ['readings', 0, 'at'], value: sec(la(1) - 30000) }, 'VALID');
    din('device-operation-log/suspended.valid', 'the manufacturer suspended the first key: a suspension concerns what the device may do, not what it signed, and is not a revocation here', bo, { op: 'set', path: ['statusRecords'], value: [F.suspended] }, 'VALID');
    din('device-operation-log/retirement-not-yet-in-effect.valid', 'a retirement of the first key dated an hour after the verifier\'s clock: not in effect yet, named', bo, { op: 'set', path: ['statusRecords'], value: [F.retiredInFuture] }, 'VALID');
    din('device-operation-log/retirement-of-another-device.valid', 'the manufacturer retired another device: the record is passed over', bo, { op: 'set', path: ['statusRecords'], value: [F.retiredOtherDevice] }, 'VALID');
    din('device-operation-log/retired-by-an-untrusted-manufacturer.valid', 'a retirement of the first key signed by a manufacturer the verifier does not trust: passed over', bo, { op: 'set', path: ['statusRecords'], value: [F.retiredByOtherManufacturer] }, 'VALID');
    din('device-operation-log/old-key-after-rotation.valid', 'beside the log, a record signed by the first key for a position after the log rotated away from it: somebody still holds that key, named; the log does not depend on it', bo, { op: 'set', path: ['otherRecords'], value: [F.oldKeyAfterRotation] }, 'VALID');
    din('device-operation-log/stranger-record.valid', 'beside the log, a record signed by a device key no credential of the log certifies: ignored, named', bo, { op: 'set', path: ['otherRecords'], value: [F.strangerRecord] }, 'VALID');
    din(bt, 'the verifier trusts two manufacturers: the log stays what it was', bo, { op: 'set', path: ['trustedManufacturers'], value: [X.ids.manufacturer, X.ids.otherManufacturer] }, 'VALID');
    { const input = clona(V.find((x) => x.id === bo).input); input.log.credentials[1] = F.credentialLastInstant;
      valid('device-operation-log/credential-last-instant.valid', A, 'the credential of the second key ends at the very instant of the last record: the last instant of a validity is inside it', src, input, { exercises: OK, levels: AP }); }
    // what was not brought or not read: nothing refuses, and the verdict is not VALID
    din('device-operation-log/status-not-read.partial', 'the manufacturer\'s status registry was not read: a retirement of a key cannot be seen', bo, { op: 'remove', path: ['statusRecords'] }, 'PARTIAL', NI);
    din('device-operation-log/no-trusted-manufacturers.partial', 'the verifier names no manufacturer it trusts: anyone can issue a manufacture credential with their own keys', bo, { op: 'remove', path: ['trustedManufacturers'] }, 'PARTIAL', NA);
    din('device-operation-log/recall-list-not-read.partial', 'the recall list both credentials name was not handed to the verifier', bo, { op: 'set', path: ['statusLists'], value: [] }, 'PARTIAL', NI);
    din('device-operation-log/anchors-not-read.partial', 'the two anchors claim a notarization and the verifier read neither on the chain: a claim is not a reading', bo, { op: 'set', path: ['readings'], value: [] }, 'PARTIAL', NN);
    din('device-operation-log/reading-not-whole-seconds.partial', 'the reading of the anchor of record 1 is not a time in whole seconds: it cannot be used, and that anchor is not read', bo, { op: 'set', path: ['readings', 0, 'at'], value: sec(la(1) + 600000) + 0.5 }, 'PARTIAL', NN);
    din(br, 'the manufacturer retired the first key half an hour after the record that rotated away from it: the two records an anchor read shows existed before the retirement count, the rotation record (whose earliest anchor came after it) does not', bo, { op: 'set', path: ['statusRecords'], value: [F.retiredAfterRotation] }, 'PARTIAL', NN);
    din('device-operation-log/retired-key-used.partial', 'beside that log, another record of the retired first key for position 1: whoever copied the key may have signed it after the retirement, so it proves nothing against the device, named', br, { op: 'set', path: ['otherRecords'], value: [F.sibling1] }, 'PARTIAL');
    din('device-operation-log/records-beyond.partial', 'beside the log, a seventh record signed by the key in force at its end: the log shown is not the latest the verifier holds', bo, { op: 'set', path: ['otherRecords'], value: [F.beyond] }, 'PARTIAL', NI);
    din('device-operation-log/retired-by-another-trusted-manufacturer.partial', 'a retirement of the first key signed by the other manufacturer the verifier trusts: not applied, and not passed over (the same key may carry that manufacturer\'s credential too)', bt, { op: 'set', path: ['statusRecords'], value: [F.retiredByOtherManufacturer] }, 'PARTIAL', NI);
    valid('device-operation-log/empty.partial', A, 'a log that carries no record: nothing in it says anything about the machine\'s operation', src, { log: X.empty, ...X.options, readings: [], beacons: [] }, { exercises: OK, verdict: 'PARTIAL', levels: { ...AP, ...NI } });
    // refused: one operation on the log or on what the verifier brings, or one change at the producer (a record or a credential signed again)
    const o = (nume, titlu, op, r, opt = {}) => invalid('device-operation-log/six-records.' + nume, titlu, bo, op, r, opt);
    const prod = (nume, titlu, cale, val, r, nota, levels = {}) => { const input = clona(V.find((x) => x.id === bo).input); let t = input; for (const k of cale.slice(0, -1)) t = t[k]; t[cale[cale.length - 1]] = clona(val);
      invalid('device-operation-log/six-records.' + nume, titlu, bo, null, r, { levels, producer: { note: nota, input, changed: [cale] } }); };
    o('form', 'the file is of another kind', { op: 'set', path: ['log', 'kind'], value: 'aere-device-bundle' }, ['operation.form'], { levels: OPRIT });
    o('form-version', 'a log of another version', { op: 'set', path: ['log', 'v'], value: 2 }, ['operation.form'], { levels: OPRIT });
    o('form-member-more', 'a member more beside the log', { op: 'add', path: ['log', 'note'], value: 'x' }, ['operation.form'], { levels: OPRIT });
    o('identity-untrusted-manufacturer', 'the verifier trusts another manufacturer: neither credential is accepted, and no record is judged', { op: 'set', path: ['trustedManufacturers'], value: [X.ids.otherManufacturer] }, ['operation.identity'], { levels: NI });
    o('identity-recalled', 'the manufacturer\'s current recall list recalls the credential of the first key: no record of it is judged (a recall carries no time)', { op: 'set', path: ['statusLists'], value: [F.recalledList] }, ['operation.identity'], { levels: NI });
    o('identity-signature', 'the ML-DSA-65 half of the manufacturer\'s signature on the first credential has one character changed', { op: 'set', path: ['log', 'credentials', 0, 'signature', 'mldsa65'], value: schimba(X.log.credentials[0].signature.mldsa65) }, ['operation.identity'], { levels: NI });
    o('identity-second-key', 'the ML-DSA-65 half of the manufacturer\'s signature on the second credential has one character changed: the records of the first key are judged, the first record of the second key is not', { op: 'set', path: ['log', 'credentials', 1, 'signature', 'mldsa65'], value: schimba(X.log.credentials[1].signature.mldsa65) }, ['operation.identity']);
    o('record-form', 'record 2 carries a state that is not one of the four', { op: 'set', path: ['log', 'records', 2, 'statement', 'state'], value: 'broken' }, ['operation.record-form'], { levels: OPRIT });
    o('record-form-day', 'record 2 is dated on a day that does not exist (September 31)', { op: 'set', path: ['log', 'records', 2, 'statement', 'at'], value: R[2].statement.at.replace(/^2026-10-01/, '2026-09-31') }, ['operation.record-form'], { levels: OPRIT });
    o('record-signature', 'the signature of record 3 has one character changed', { op: 'set', path: ['log', 'records', 3, 'signature', 'value'], value: schimba(R[3].signature.value) }, ['operation.record-signature']);
    o('record-signature-member-more', 'the signature object of record 3 carries a member more: another text of the same signed record', { op: 'add', path: ['log', 'records', 3, 'signature', 'note'], value: 'x' }, ['operation.record-signature']);
    o('record-removed', 'record 3 taken out: record 4 stands at position 3 and names a record that is not before it', { op: 'remove', path: ['log', 'records', 3] }, ['operation.record-prev', 'operation.record-seq']);
    o('record-time-ahead', 'the verifier\'s clock is at hour 4: record 4 is dated more than its tolerance ahead of it', { op: 'set', path: ['now'], value: new Date(Date.parse(X.options.now) - 2 * OPL.ORA).toISOString() }, ['operation.record-time']);
    invalid('device-operation-log/clock-30s-behind.record-time-no-tolerance', 'the same clock, 30 seconds behind the last record, and the verifier allows its clock no tolerance', bc, { op: 'add', path: ['clockSkewS'], value: 0 }, ['operation.record-time']);
    o('key-retired', 'the manufacturer retired the first key at the very time of record 1: record 1 is refused, and record 0, which no anchor read shows existed before, is not counted', { op: 'set', path: ['statusRecords'], value: [F.retiredAtRecord1] }, ['operation.key-retired']);
    // NOT a vector, said: the credential of the second key taken out (the rotation names a key no credential of the log certifies). The
    // verifier refuses it for `rotation`; with that rule planted out, though, the walk reaches a position with no key in force and the
    // verifier's own guard against a walk that stops without a refusal throws, which this suite's control counts as a broken vector, not a
    // fail (measured 2026-10-20). The case is held by the operation component's own probe (its row A25), where the planting turns it red
    o('anchor-envelope', 'the anchor of record 1 names another device as its source after it was hashed', { op: 'set', path: ['log', 'anchors', 0, 'statement', 'source'], value: X.ids.key2 }, ['operation.anchor-envelope']);
    o('witness-time', 'the verifier read the anchor of record 1 two minutes before the time the record carries: the record is dated after it was on the chain', { op: 'set', path: ['readings', 0, 'at'], value: sec(la(1) - 120000) }, ['operation.witness-time']);
    o('beacon-hash', 'record 2 names block 1002 with a hash the verifier did not read there', { op: 'set', path: ['beacons', 2, 'hash'], value: '0x' + 'ab'.repeat(32) }, ['operation.beacon-hash']);
    o('beacon-time', 'the verifier read block 1002 two minutes after the time record 2 carries: the record is dated before the block it names existed', { op: 'set', path: ['beacons', 2, 'at'], value: sec(la(2) + 120000) }, ['operation.beacon-time']);
    o('equivocation', 'beside the log, another record the second key signed for position 3: a proof of equivocation', { op: 'set', path: ['otherRecords'], value: [F.sibling3] }, ['operation.equivocation']);
    o('equivocation-first-key', 'beside the log, another record the first key signed for position 1', { op: 'set', path: ['otherRecords'], value: [F.sibling1] }, ['operation.equivocation']);
    const r3 = ['log', 'records', 3];
    prod('record-key', 'record 3 signed by the first key, which the log rotated away from at record 2', r3, F.recordKey, ['operation.record-key'], 'the holder of the first key signed position 3 under its own device id');
    prod('record-seq', 'record 3 carries position 7, signed again by the second key', r3, F.recordSeq, ['operation.record-seq'], 'the second key signed record 3 with seq 7');
    prod('record-prev', 'record 3 names record 1 as the one before it, signed again by the second key', r3, F.recordPrev, ['operation.record-prev'], 'the second key signed record 3 naming the hash of record 1');
    prod('record-time-back', 'record 3 dated a minute before record 2, signed again by the second key (naming no block)', r3, F.recordTimeBack, ['operation.record-time'], 'the second key signed record 3 with an earlier time and no block');
    prod('record-counter', 'record 3 with a counter one lower than record 2\'s, signed again by the second key', r3, F.recordCounter, ['operation.record-counter'], 'the second key signed record 3 with a lower counter');
    prod('key-window-before', 'record 0 dated 31 days before the time it carried, a day before its credential begins, signed again by the first key (naming no block)', ['log', 'records', 0], F.keyWindowBefore, ['operation.key-window'], 'the first key signed record 0 with a time before its credential\'s validity');
    const c1 = ['log', 'credentials', 1];
    prod('key-window-ended', 'the credential of the second key ends at hour 4: record 4 is dated after it', c1, F.credentialEnded, ['operation.key-window'], 'the manufacturer certified the second key until hour 4');
    prod('rotation-model', 'the credential of the second key is for another model', c1, F.credentialOtherModel, ['operation.rotation'], 'the manufacturer certified the second key for model AX-300');
    prod('rotation-serial', 'the credential of the second key is for another serial', c1, F.credentialOtherSerial, ['operation.rotation'], 'the manufacturer certified the second key for serial SN-0002');
    prod('rotation-other-key', 'the second credential of the log certifies another key than the one the rotation names', c1, F.credentialOtherKey, ['operation.rotation'], 'the manufacturer\'s credential of a third key stands where the second key\'s should');
    prod('anchor-envelope-other-source', 'an anchor of record 1 that hashes right and names another device as its source', ['log', 'anchors', 0], F.anchorOtherSource, ['operation.anchor-envelope'], 'an anchor envelope about record 1 built with another source');
    // the verifier's own verdict on every vector above: a vector that says what the verifier does not is not written
    for (const v of V.filter((x) => x.artifact === A)) { const i = v.input, op = { now: i.now }; for (const k of ['clockSkewS', 'trustedManufacturers', 'statusLists', 'statusRecords', 'readings', 'beacons', 'otherRecords']) if (i[k] !== undefined) op[k] = i[k];
      const r = OP.verifyOperation(i.log, op), ast = v.expected.failed.map((x) => x.replace(/^operation\./, '')).sort();
      if (r.verdict !== v.expected.verdict || r.rules.join() !== ast.join()) throw new Error(`vector ${v.id}: the operation verifier gives ${r.verdict} [${r.rules}], the vector says ${v.expected.verdict} [${ast}]`); } }
  // (P) the reputation of a machine (2026-10-20, B7): the figures somebody states for the facts of an operation log and the parameters chosen,
  // checked by computing the published formula aere-device-reputation/1 again. DERIVED by the producer of these vectors in the device operation
  // component (its genereaza-vectori.mjs: eight logs made once by its producers, every key discarded; the operation verifier gives the facts,
  // the formula gives the reputation, one operation on a VALID input gives each INVALID one). Each of its vectors is taken through this suite's
  // forms: an INVALID one is its base here with the one operation applied here, and must be byte for byte the input the component derived
  { const A = 'device-reputation'; const RK = Object.keys(HARTA).filter((r) => r.startsWith('reputation.'));
    for (const m of vectoriReputatie()) {
      if (m.artifact !== A) throw new Error('the reputation producer gave a vector of another kind: ' + m.id);
      if (!m.base) valid(m.id, A, m.title, 'the device operation component, ' + m.source, m.input, { exercises: RK });
      else invalid(m.id, m.title, m.base, m.mutation, m.expected.failed);
      const v = V[V.length - 1];
      if (JSON.stringify(v.input) !== JSON.stringify(m.input) || JSON.stringify(v.expected) !== JSON.stringify({ verdict: m.expected.verdict, failed: m.expected.failed, levels: v.expected.levels }) || LEVELS.some((l) => v.expected.levels[l] !== m.expected.levels[l]))
        throw new Error('vector ' + m.id + ': this suite\'s form of it is not what the device operation component derived'); } }
  // (E) a dataset: a record, a range answer, a consistency proof, an availability sample
  const DS = P.dataset; const REC = ['dataset.form', 'dataset.commitment', 'dataset.field', 'dataset.inclusion']; const src = 'producer (verifiable-data), random salts, generated ' + P.at;
  valid('dataset-record/r5.valid', 'dataset-record', 'one record against the commitment of version 2, two fields disclosed', src, { record: DS.record, commitment: DS.newer }, { exercises: REC });
  const inr = (nume, titlu, op, r) => invalid('dataset-record/r5.' + nume, titlu, 'dataset-record/r5.valid', op, [r]);
  const altHex = (h) => h.slice(0, -1) + (h.endsWith('0') ? '1' : '0');
  inr('form', 'the field commitments are not an object', { op: 'set', path: ['record', 'c'], value: 'x' }, 'dataset.form');
  inr('commitment', 'the record names another commitment', { op: 'set', path: ['record', 'commitmentHash'], value: altHex(DS.record.commitmentHash) }, 'dataset.commitment');
  inr('field', 'a disclosed value changed after commitment', { op: 'set', path: ['record', 'disclosed', 'age', 'value'], value: DS.record.disclosed.age.value + 1 }, 'dataset.field');
  inr('field-no-salt', 'a disclosed field shown without its salt', { op: 'remove', path: ['record', 'disclosed', 'age', 'salt'] }, 'dataset.field');
  inr('inclusion', 'one hash of the log proof changed', { op: 'set', path: ['record', 'logProof', 'path', 0], value: altHex(DS.record.logProof.path[0]) }, 'dataset.inclusion');
  const ANS = [...REC, 'dataset.index', 'dataset.range', 'dataset.order', 'dataset.completeness'];
  if (DS.answer.rows.length < 4) throw new Error('the fresh dataset answer has under four rows; regenerate with --proaspat');
  valid('dataset-answer/age-30-45.valid', 'dataset-answer', 'a range query on an indexed field: every row, and the two neighbours that prove nothing is missing', src, { answer: DS.answer, commitment: DS.newer }, { exercises: ANS });
  const rasp = (nume, titlu, op, r) => invalid('dataset-answer/age-30-45.' + nume, titlu, 'dataset-answer/age-30-45.valid', op, [r]);
  rasp('commitment', 'an answer that names another version than the commitment it is checked against', { op: 'set', path: ['answer', 'version'], value: DS.answer.version - 1 }, 'dataset.commitment');
  rasp('index-size', 'the answer states another index size than the commitment', { op: 'set', path: ['answer', 'indexSize'], value: DS.answer.indexSize + 1 }, 'dataset.commitment');
  rasp('index-undisclosed', 'a row that does not disclose the queried field', { op: 'remove', path: ['answer', 'rows', 1, 'disclosed', 'age'] }, 'dataset.index');
  rasp('index', 'one hash of a row\'s index proof changed', { op: 'set', path: ['answer', 'rows', 1, 'indexProof', 'path', 0], value: altHex(DS.answer.rows[1].indexProof.path[0]) }, 'dataset.index');
  rasp('range', 'the answer claims a narrower range than the rows it returns', { op: 'set', path: ['answer', 'to'], value: DS.answer.rows[0].disclosed.age.value }, 'dataset.range');
  rasp('completeness', 'a row dropped from the middle of the run', { op: 'remove', path: ['answer', 'rows', 1] }, 'dataset.completeness');
  { // the two forgeries only the SERVER of an answer can make: a matching row withheld and shown as the neighbour that closes the run
    const b = V.find((x) => x.id === 'dataset-answer/age-30-45.valid'); const vecin = (r) => ({ pos: r.pos, value: r.disclosed.age.value, i: r.i, recordLeaf: BAZA.frunzaInregistrare(r.id, r.c), indexProof: r.indexProof });
    const dupa = clona(b.input); const ultima = dupa.answer.rows.pop(); dupa.answer.after = vecin(ultima);
    invalid('dataset-answer/age-30-45.completeness-last', 'the last matching row withheld and shown as the neighbour after the run (its value is still in range)', 'dataset-answer/age-30-45.valid', null, ['dataset.completeness'], { producer: { note: 'the server dropped the last row and presented it as the neighbour after', input: dupa, changed: [['answer', 'rows', dupa.answer.rows.length], ['answer', 'after']] } });
    const inainte = clona(b.input); const prima = inainte.answer.rows.shift(); inainte.answer.before = vecin(prima);
    invalid('dataset-answer/age-30-45.completeness-first', 'the first matching row withheld and shown as the neighbour before the run', 'dataset-answer/age-30-45.valid', null, ['dataset.completeness'], { producer: { note: 'the server dropped the first row and presented it as the neighbour before', input: inainte, changed: [['answer', 'rows'], ['answer', 'before']] } }); }
  { // order sits under the index root: two publishers of the same two records, one builds the index sorted, the other not
    const recs = [{ id: 'x', k: 'b', salt: '00'.repeat(16) }, { id: 'y', k: 'a', salt: '11'.repeat(16) }].map((r) => { const c = { k: BAZA.angajamentCamp('k', r.k, r.salt) }; return { ...r, c, leaf: BAZA.frunzaInregistrare(r.id, c) }; });
    const log = merkleTree(recs.map((r) => r.leaf)); const dov = (p) => ({ index: p.index, treeSize: p.treeSize, path: p.path });
    const publica = (ordine, nume) => { const idx = merkleTree(ordine.map((i) => BAZA.frunzaIndex('k', recs[i].k, i, recs[i].leaf)));
      const c = { v: 1, format: BAZA.FORMAT, name: nume, version: 1, size: 2, logRoot: log.root(), createdAt: '2026-10-03T00:00:00.000Z', indexes: { k: { root: idx.root(), size: 2 } }, previous: null };
      const rand = (pos) => { const i = ordine[pos]; return { pos, i, id: recs[i].id, c: recs[i].c, disclosed: { k: { value: recs[i].k, salt: recs[i].salt } }, logProof: dov(log.inclusionProof(i, 2)), indexProof: dov(idx.inclusionProof(pos, 2)) }; };
      return { answer: { v: 1, kind: BAZA.KIND_RASPUNS, name: nume, version: 1, commitmentHash: BAZA.hashAngajament(c), field: 'k', from: 'a', to: 'b', indexSize: 2, rows: [rand(0), rand(1)], before: null, after: null }, commitment: c }; };
    valid('dataset-answer/two-records.valid', 'dataset-answer', 'two records, the index built in sorted order', 'producer formulas (verifiable-data), fixed salts', publica([1, 0], 'two-records'), { exercises: ANS });
    invalid('dataset-answer/two-records.order', 'the same two records from a publisher whose index is not sorted: every proof holds, the order does not', 'dataset-answer/two-records.valid', null, ['dataset.order'],
      { producer: { note: 'the publisher built the index in record order instead of sorted order; the index root, the commitment hash and the rows follow from that', input: publica([0, 1], 'two-records'), changed: [['commitment', 'indexes', 'k', 'root'], ['answer', 'commitmentHash'], ['answer', 'rows']] } }); }
  valid('dataset-consistency/v1-v2.valid', 'dataset-consistency', 'version 1 is a prefix of version 2', src, { proof: DS.consistency, older: DS.older, newer: DS.newer }, { exercises: ['dataset.commitment', 'dataset.consistency'] });
  invalid('dataset-consistency/v1-v2.commitment', 'the proof names another newer commitment', 'dataset-consistency/v1-v2.valid', { op: 'set', path: ['proof', 'to', 'commitmentHash'], value: altHex(DS.consistency.to.commitmentHash) }, ['dataset.commitment']);
  invalid('dataset-consistency/v1-v2.consistency', 'one hash of the consistency path changed', 'dataset-consistency/v1-v2.valid', { op: 'set', path: ['proof', 'proof', 'path', 0], value: altHex(DS.consistency.proof.path[0]) }, ['dataset.consistency']);
  valid('dataset-sample/four-of-sixteen.valid', 'dataset-sample', 'four positions drawn from a seed, each served and verified', src, { commitment: DS.newer, k: DS.sample.k, seed: DS.sample.seed, served: DS.sample.served }, { exercises: [...REC, 'dataset.sample'] });
  invalid('dataset-sample/four-of-sixteen.sample', 'the publisher does not serve one of the sampled records', 'dataset-sample/four-of-sixteen.valid', { op: 'remove', path: ['served', Object.keys(DS.sample.served)[0]] }, ['dataset.sample']);
  return V;
}

const text = (v) => JSON.stringify(v, null, 1) + '\n';
function fisiere(vectori) {
  const out = new Map(); const reguli = {};
  for (const v of vectori) { if (out.has(v.id + '.json')) throw new Error('two vectors with the id ' + v.id); out.set(v.id + '.json', text(v)); for (const r of v.expected.failed) (reguli[r] || (reguli[r] = [])).push(v.id); }
  const artifacte = {}; for (const v of vectori) artifacte[v.artifact] = (artifacte[v.artifact] || 0) + 1;
  const index = { v: 1, kind: 'aere-conformance-vector-index', count: vectori.length, artifacts: artifacte, offline: vectori.filter((v) => !v.requires.length).length, online: vectori.filter((v) => v.requires.length).length,
    rules: Object.fromEntries(Object.keys(reguli).sort().map((r) => [r, reguli[r]])), vectors: vectori.map((v) => ({ id: v.id, artifact: v.artifact, verdict: v.expected.verdict, requires: v.requires, sha256: sha256(Buffer.from(out.get(v.id + '.json'), 'utf8')) })) };
  out.set('INDEX.json', text(index)); return out;
}
const peDisc = (d, pre = '') => (fs.existsSync(d) ? fs.readdirSync(d, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? peDisc(path.join(d, e.name), pre + e.name + '/') : [pre + e.name])) : []);

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const a = process.argv.slice(2);
  if (a.includes('--proaspat')) await proaspat(a.includes('--tot'), a.flatMap((x, i) => (x === '--refa' && a[i + 1] ? [a[i + 1]] : [])));
  const out = fisiere(construieste());
  if (a.includes('--verifica')) {
    let dif = 0; for (const [f, t] of out) { const p = path.join(DIR, f); if (!fs.existsSync(p) || fs.readFileSync(p, 'utf8').replace(/\r\n/g, '\n') !== t) { dif++; console.log('DIFERIT: ' + f); } }
    const straine = peDisc(DIR).filter((f) => !out.has(f)); if (straine.length) { dif += straine.length; console.log('STRAINE: ' + straine.join(', ')); }
    console.log(dif ? `DIFERIT (${dif})` : `LA ZI (${out.size - 1} vectors + INDEX.json)`); process.exitCode = dif ? 1 : 0;
  } else {
    for (const f of peDisc(DIR)) if (!out.has(f)) fs.rmSync(path.join(DIR, f));
    for (const [f, t] of out) { const p = path.join(DIR, f); fs.mkdirSync(path.dirname(p), { recursive: true }); fs.writeFileSync(p, t); }
    const idx = JSON.parse(out.get('INDEX.json')); console.log(`written ${idx.count} vectors (${idx.offline} offline, ${idx.online} need testnet 28001): ` + Object.entries(idx.artifacts).map(([k, n]) => k + ' ' + n).join(', '));
  }
}
