// reguli.mjs: which verifiers the conformance suite enrols, the rules each of them NAMES (derived from its code, never typed here as
// a list of its own), the public id and the level of each rule.
//
// A verifier that lives in this repository as a module exports `REGULI` (the rules it can name; its helper throws on any other) and
// carries a /*PAZA:<rule>*/ marker on every check of a rule. The derivation imports the module, reads its source, and requires:
// declared == marked == mapped below. A rule added to a verifier and not mapped here, or mapped here and gone from the verifier, is a
// refusal of the derivation, not a silent drift. The AIP-23 reference verifier (verify-proof.mjs) is a published program, not edited
// for this suite: its rules are its level names, read from its `level('<name>', ... 'FAILED'` sites, and every FAILED site of its
// `finality` level must be classified below (anchoring or finality) or the derivation refuses.
import fs from 'node:fs'; import path from 'node:path'; import { fileURLToPath, pathToFileURL } from 'node:url';

const AICI = path.dirname(fileURLToPath(import.meta.url));
export const LEVELS = ['integrity', 'authenticity', 'anchoring', 'finality'];
/** The AIP-23 reference verifier: AERE_VERIFY_PROOF=<verify-proof.mjs> (published at aere.network/tools), or the development repository. */
export const VERIFY_PROOF = process.env.AERE_VERIFY_PROOF || path.resolve(AICI, '..', '..', 'verificator-falcon', 'verify-proof.mjs');

/** The modules judged in-process. `env` names the variable through which the planting control substitutes a planted copy. */
export const MODULE = {
  risc: { url: new URL('../payments/risc.mjs', import.meta.url), env: 'AERE_CONF_MODUL_RISC' },
  chitanta: { url: new URL('../payments/chitanta.mjs', import.meta.url), env: 'AERE_CONF_MODUL_CHITANTA' },
  piata: { url: new URL('../market-settlement/piata.mjs', import.meta.url), env: 'AERE_CONF_MODUL_PIATA' },
  baza: { url: new URL('../verifiable-data/baza.mjs', import.meta.url), env: 'AERE_CONF_MODUL_BAZA' },
  aitrust: { url: new URL('../ai-trust/lant-de-incredere.mjs', import.meta.url), env: 'AERE_CONF_MODUL_AITRUST' },
  sidecar: { url: new URL('../verify-layer/sidecar.mjs', import.meta.url), env: 'AERE_CONF_MODUL_SIDECAR' },
  arbore: { url: new URL('../verify-layer/jurnal-arbore.mjs', import.meta.url), env: 'AERE_CONF_MODUL_ARBORE' },
  ledger: { url: new URL('../agents/agent-ledger.mjs', import.meta.url), env: 'AERE_CONF_MODUL_LEDGER' },
  identity: { url: new URL('../identity/identity.mjs', import.meta.url), env: 'AERE_CONF_MODUL_IDENTITY' },
  device: { url: new URL('../device-identity/device.mjs', import.meta.url), env: 'AERE_CONF_MODUL_DEVICE' },
  // 2026-10-18 (B10): SD-JWT (RFC 9901) and its SD-JWT VC profile. The profile imports sdjwt.mjs from its real file: a planted copy of
  // sdjwt.mjs is reached only by the sdjwt-presentation artifact, so no sdjwt-vc vector expects a rule of sdjwt (it may exercise them)
  sdjwt: { url: new URL('../identity/sdjwt.mjs', import.meta.url), env: 'AERE_CONF_MODUL_SDJWT' },
  sdjwtvc: { url: new URL('../identity/sdjwt-vc.mjs', import.meta.url), env: 'AERE_CONF_MODUL_SDJWTVC' },
  // 2026-10-18 (B16): the two verifiers of the identity component that sit on top of the presentation verifier. Both import identity.mjs
  // from its real file: a planted copy of identity.mjs is reached only by the identity-presentation artifact
  travelrule: { url: new URL('../identity/travel-rule.mjs', import.meta.url), env: 'AERE_CONF_MODUL_TRAVELRULE' },
  compliance: { url: new URL('../identity/conformitate.mjs', import.meta.url), env: 'AERE_CONF_MODUL_COMPLIANCE' },
  // 2026-10-20 (B7): what a machine with an identity signs about its own operation over time, and the reputation computed from the facts
  // its verifier derives. The operation verifier imports device.mjs from its real file: a planted copy of device.mjs is reached only by the
  // device-bundle artifact. The reputation module is judged alone (its input is facts, not a log)
  operation: { url: new URL('../device-operation/operation.mjs', import.meta.url), env: 'AERE_CONF_MODUL_OPERATION' },
  reputation: { url: new URL('../device-operation/reputation.mjs', import.meta.url), env: 'AERE_CONF_MODUL_REPUTATION' },
};
export const caleModul = (k) => process.env[MODULE[k].env] || fileURLToPath(MODULE[k].url);
export const incarca = (k) => import(pathToFileURL(caleModul(k)).href);

const I = 'integrity', AU = 'authenticity', AN = 'anchoring';
/**
 * How a verifier MARKS its rules in code. `paza`: a comment marker on every check of a rule (the planting makes the marked check true).
 * `apel`: every refusal names its rule where it calls the verifier's one refusal helper (`apel.re` finds those calls; `apel.planteaza`
 * rewrites that helper, in a copy, so that it drops the refusals of one rule). Either way a rule is planted out WHOLE, in a copy.
 */
const APEL = {
  aitrust: { re: /(?:\bfail|fail : unm\))\('[a-z]+', '([a-z-]+)'/g,
    planteaza: (src, r) => { const a = "const fail = (l, reason, detail) => { if (!REGULI.includes(reason)) throw new Error('ai-trust: undeclared rule ' + reason); "; return src.split(a).length === 2 ? src.replace(a, () => a + `if (reason === '${r}') return; `) : null; } },
};
export const marcajul = (sursa) => APEL[sursa] || null;
/** verifier -> { artifacts it judges, where its rules come from, source rule -> [public id, level, what the rule says] } */
export const VERIFICATOARE = {
  'aip23-envelope': { artifacts: ['envelope'], sursa: 'verify-proof', reguli: {
    form: ['envelope.form', I, 'the envelope has a statement (object) and a statementHash (0x + 64 hex)'],
    integrity: ['envelope.integrity', I, 'sha256 of the canonical statement text is the statementHash'],
    signature: ['envelope.signature', 'authenticity', 'the ML-DSA signature the envelope carries verifies over the canonical statement text'],
    finality: ['envelope.finality', 'anchoring', 'the statementHash is recorded in the notary under a state root that a verified post-quantum anchor certificate covers (level by site: see finalitySites)'] } },
  'payment-risk': { artifacts: ['payment-risk'], sursa: 'risc', reguli: {
    forma: ['risk.form', I, 'payer and payee are addresses; chain, asset, a positive integer amount and the time are given'],
    activ: ['risk.asset', I, 'the asset on that chain is allowed by the declared policy'],
    contrapartida: ['risk.counterparty', I, 'the payee is not the payer and is not a refused counterparty of the policy'],
    curs: ['risk.rate', I, 'the USD rate is declared (value, source, time) when the policy requires it'],
    limita: ['risk.limit', I, 'the amount in USD is within the per-payment limit of the policy'],
    fereastra: ['risk.window', I, 'the amount and the count stay within the sliding window of the policy'] } },
  'payment-receipt': { artifacts: ['payment-receipt'], sursa: 'chitanta', reguli: {
    legatura: ['receipt.binding', I, 'the settlement envelope commits to this instruction and says the same thing'],
    suma: ['receipt.amount', I, 'the USD amount is the amount at the declared rate, exactly'],
    politica: ['receipt.policy', I, 'the policy shown hashes to the policy the risk verdict names'],
    risc: ['receipt.risk', I, 'the risk verdict reproduces from the inputs and the policy, and it allowed this payment'],
    lant: ['receipt.chain', I, 'the transaction supplied is this payment: payer, payee, value, block, mined'] } },
  'market-timeline': { artifacts: ['market-timeline'], sursa: 'piata', reguli: {
    forma: ['market.form', I, 'the timeline is well formed: events with name, arguments, sender, integer time and block; the job and the constants with their integer fields'],
    intreg: ['market.complete', I, 'the timeline carries every event the job state implies: posted; claimed when a provider is set; submitted and disputed when their times are set'],
    postare: ['market.posting', I, 'the JobPosted event matches the job (requester, spec, deadline, reward)'],
    termen: ['market.deadline', I, 'claim and submission are within the deadline; an expiry refund only after it'],
    fereastra: ['market.window', I, 'a dispute is raised inside the challenge window; a third party finalizes only after it'],
    arbitru: ['market.arbiter', I, 'a dispute is resolved by the arbiter, or timed out only after the arbitration timeout'],
    plata: ['market.payout', I, 'the terminal payout matches the final state (who, how much, which bond)'],
    rezultat: ['market.result', I, 'the result bytes hash to the commitment on chain'],
    replay: ['market.replay', I, 'the public task recomputed agrees with who was paid or slashed'],
    dovada: ['market.proof', I, 'the execution envelope names this job and existed before the window closed'] } },
  dataset: { artifacts: ['dataset-record', 'dataset-answer', 'dataset-consistency', 'dataset-sample'], sursa: 'baza', reguli: {
    forma: ['dataset.form', I, 'a row carries its field commitments and its disclosed fields'],
    angajament: ['dataset.commitment', I, 'the record, answer or proof names the commitment it is checked against'],
    camp: ['dataset.field', I, 'a disclosed value opens its salted field commitment'],
    includere: ['dataset.inclusion', I, 'the record is in the log of that version (RFC 9162 inclusion)'],
    index: ['dataset.index', I, 'the row is at its stated position of the sorted index'],
    interval: ['dataset.range', I, 'every row returned is inside the queried range'],
    ordine: ['dataset.order', I, 'consecutive rows are in index order'],
    completitudine: ['dataset.completeness', I, 'the rows are the whole contiguous run; the neighbours on both sides are outside the range'],
    consistenta: ['dataset.consistency', I, 'the older log is a prefix of the newer (RFC 9162 consistency) and the versions are linked'],
    esantion: ['dataset.sample', I, 'every sampled position is served and verifies'] } },
  'ai-trust': { artifacts: ['ai-trust-bundle'], sursa: 'aitrust', reguli: {
    form: ['aitrust.form', I, 'the bundle has the format, an identity, a ledger with its policy, and a Proof of AI envelope'],
    'identity-mismatch': ['aitrust.identity-mismatch', AU, 'the id derived from the key is the one the bundle, the ledger and the output name'],
    'identity-key': ['aitrust.identity-key', AU, 'the public key of the identity can be read'],
    'version-attestation': ['aitrust.version-attestation', I, 'the Proof of Software attestation of the model artifact verifies as an envelope'],
    'version-artifact-mismatch': ['aitrust.version-artifact-mismatch', I, 'the output names model weights that the attestation covers'],
    'version-label-mismatch': ['aitrust.version-label-mismatch', I, 'the output and the attestation name the same model version'],
    'runtime-record': ['aitrust.runtime-record', I, 'the runtime record is a verified runtime attestation'],
    'runtime-artifact-mismatch': ['aitrust.runtime-artifact-mismatch', I, 'the host ran the artifact the output names'],
    'runtime-after-output': ['aitrust.runtime-after-output', I, 'the runtime record is not dated after the output'],
    'audit-log-broken': ['aitrust.audit-log-broken', I, 'the hash chain of the audit log given is intact'],
    'runtime-not-in-audit-log': ['aitrust.runtime-not-in-audit-log', I, 'the runtime record is an entry of the audit log given'],
    'audit-head': ['aitrust.audit-head', I, 'the audit log continues the attested head given'],
    'witness-head': ['aitrust.witness-head', AN, 'every notarized head given is a head of this ledger, recorded on the chain'],
    'policy-hash': ['aitrust.policy-hash', I, 'the policy given hashes to the policy hash the bundle pins'],
    'ledger-invalid': ['aitrust.ledger-invalid', I, 'the ledger verifies under its policy (signatures, chain, every decision re-derived)'],
    'output-not-in-ledger': ['aitrust.output-not-in-ledger', I, 'a ledger entry links this Proof of AI envelope'],
    'action-refused': ['aitrust.action-refused', I, 'the ledger entry of the output was allowed by the policy'],
    'ledger-time-mismatch': ['aitrust.ledger-time-mismatch', I, 'the ledger entry and the output are dated within the tolerance'],
    policy: ['aitrust.policy', I, 'the policy given is a policy'],
    'provenance-envelope': ['aitrust.provenance-envelope', I, 'the Proof of AI envelope verifies as an envelope of its kind'],
    'provenance-finality': ['aitrust.provenance-finality', AN, 'a notarization the Proof of AI envelope claims is on the chain'] } },
  'audit-log': { artifacts: ['audit-log'], sursa: 'sidecar', reguli: {
    intrare: ['auditlog.entry', I, 'the log is a list, and each entry is a log entry'],
    seq: ['auditlog.seq', I, 'the entries are numbered from zero, without a gap'],
    lant: ['auditlog.chain', I, 'each entry links the hash of the one before it'],
    hash: ['auditlog.hash', I, 'the hash of each entry is the hash of its content'],
    'cap-forma': ['auditlog.head-form', I, 'the attested head is an audit head attestation with a count and a head hash'],
    'cap-hash': ['auditlog.head-hash', I, 'the statementHash of the attested head is the hash of its statement'],
    'cap-nesemnat': ['auditlog.head-unsigned', AU, 'the head is signed when a signer is required'],
    'cap-schema': ['auditlog.head-scheme', AU, 'the head signature is an ml-dsa-65 signature, made with an ML-DSA-65 key'],
    'cap-cheie': ['auditlog.head-key', AU, 'the public key of the head signature can be read'],
    'cap-semnatura': ['auditlog.head-signature', AU, 'the head signature verifies over the statement'],
    'cap-semnatar': ['auditlog.head-signer', AU, 'the head is signed by the expected signer'],
    'cap-scurt': ['auditlog.head-short', I, 'the log has at least as many entries as the attested head covers'],
    'cap-rescris': ['auditlog.head-rewritten', I, 'the entry at the attested point is the attested head (the history before it was not rewritten)'] } },
  'audit-tree': { artifacts: ['audit-inclusion', 'audit-consistency'], sursa: 'arbore', reguli: {
    'dovada-forma': ['audittree.proof-form', I, 'the proof is an inclusion or a consistency proof that can be read'],
    'arbore-forma': ['audittree.head-form', I, 'the tree head is a tree head attestation with a size and a root'],
    'arbore-hash': ['audittree.head-hash', I, 'the statementHash of the tree head is the hash of its statement'],
    'includere-index': ['audittree.inclusion-index', I, 'the entry shown is the entry of the index proven'],
    'includere-intrare': ['audittree.inclusion-entry', I, 'the hash of the entry shown is the hash of its content'],
    'includere-plic': ['audittree.inclusion-envelope', I, 'the envelope inside the entry hashes to its statementHash'],
    'includere-frunza': ['audittree.inclusion-leaf', I, 'the leaf is the leaf of this entry'],
    'includere-drum': ['audittree.inclusion-path', I, 'the path leads from the leaf to the root (RFC 9162 inclusion)'],
    'includere-cap': ['audittree.inclusion-head', I, 'the proof is for the tree of the head given (size and root)'],
    'consistenta-inceput': ['audittree.consistency-start', I, 'the consistency proof starts at the old head'],
    'consistenta-sfarsit': ['audittree.consistency-end', I, 'the consistency proof ends at the new head'],
    consistenta: ['audittree.consistency', I, 'the new tree extends the old one (RFC 9162 consistency)'] } },
  'agent-ledger': { artifacts: ['agent-ledger'], sursa: 'ledger', reguli: {
    registru: ['agents.ledger-form', I, 'a ledger with a list of entries is given'],
    politica: ['agents.policy', I, 'the policy given is a policy, and hashes to the hash the verifier pins'],
    'alta-politica': ['agents.other-policy', I, 'the ledger and every entry name the policy given, and the policy is this agent\'s'],
    sesiune: ['agents.session', I, 'the session is the one derived from the agent and the policy'],
    cheie: ['agents.key', AU, 'the agent key can be read and is an ML-DSA-65 key'],
    identitate: ['agents.identity', AU, 'the agent id is derived from the key'],
    ancora: ['agents.anchor', I, 'every anchor given names an entry of this ledger, with a time'],
    seq: ['agents.seq', I, 'the entries are numbered from zero, without a gap'],
    lant: ['agents.chain', I, 'each entry links the hash of the one before it'],
    corp: ['agents.body', I, 'the body of an entry names the agent, the session and the sequence number of its header'],
    semnatura: ['agents.signature', AU, 'every entry is signed by the agent key'],
    hash: ['agents.hash', I, 'the hash of each entry reproduces'],
    timp: ['agents.time', I, 'entry times do not go backwards and stay within the bounds the verifier has (its clock, a witnessed start, the anchors)'],
    revocare: ['agents.revocation', I, 'a revocation entry carries a revocation that verifies, and says what it carries'],
    aprobari: ['agents.approvals', I, 'an approvals field, when present, is a list that is not empty'],
    decizie: ['agents.decision', I, 'every decision written is the decision the policy gives when replayed'] } },
  // a presentation of a post-quantum credential (hybrid Ed25519 + ML-DSA-65), judged with what the verifier brings: its audience, its
  // nonce, its clock, the issuers it trusts, the status lists and the revocations it was handed
  identity: { artifacts: ['identity-presentation'], sursa: 'identity', reguli: {
    form: ['identity.form', I, 'the presentation, its credential and its binding are well formed'],
    'issuer-id': ['identity.issuer-id', AU, 'the issuer id is the id derived from the issuer keys in the credential'],
    'holder-id': ['identity.holder-id', AU, 'the holder id is the id derived from the holder keys in the credential'],
    'credential-signature': ['identity.credential-signature', AU, 'the credential is signed by its issuer, Ed25519 and ML-DSA-65, both'],
    'issuer-trusted': ['identity.issuer-trusted', AU, 'the issuer is one of the issuers the verifier trusts'],
    'credential-window': ['identity.credential-window', I, 'the credential is valid on the verifier\'s clock'],
    'status-list': ['identity.status-list', I, 'a current status list of the issuer, handed to the verifier, can be read at the credential\'s index'],
    'credential-revoked': ['identity.credential-revoked', I, 'no current status list of the issuer revokes the credential'],
    'sd-distinct': ['identity.sd-distinct', I, 'the digests the credential signs are distinct'],
    'disclosure-readable': ['identity.disclosure-readable', I, 'every disclosure shown is in its one canonical form (salt of 16 bytes or more, an allowed name)'],
    'disclosure-signed': ['identity.disclosure-signed', I, 'the digest of every disclosure shown is one the issuer signed'],
    'disclosure-once': ['identity.disclosure-once', I, 'no claim is disclosed twice'],
    'disclosure-plain': ['identity.disclosure-plain', I, 'no disclosure covers a claim the credential has in the clear'],
    'claim-name': ['identity.claim-name', I, 'every plain claim has an allowed name'],
    'binding-credential': ['identity.binding-credential', I, 'the presenter signed for this credential'],
    'binding-disclosures': ['identity.binding-disclosures', I, 'the presenter signed for exactly the disclosures shown'],
    'binding-delegations': ['identity.binding-delegations', I, 'the presenter signed for exactly the delegation chain shown'],
    presenter: ['identity.presenter', AU, 'the presenter is the holder, or the last delegate of the chain'],
    'presentation-signature': ['identity.presentation-signature', AU, 'the presentation is signed by the presenter, Ed25519 and ML-DSA-65, both'],
    audience: ['identity.audience', I, 'the presentation was made for this verifier'],
    nonce: ['identity.nonce', I, 'the presentation carries the nonce this verifier gave'],
    freshness: ['identity.freshness', I, 'the presentation was made within the allowed age of the verifier\'s clock'],
    'chain-length': ['identity.chain-length', I, 'the delegation chain has at most eight links'],
    'delegation-form': ['identity.delegation-form', I, 'every link of the chain is a delegation'],
    'delegation-ids': ['identity.delegation-ids', AU, 'in every link, the giver and the delegate carry the ids derived from their keys'],
    'delegation-from': ['identity.delegation-from', AU, 'the first link is given by the holder, every other by the delegate of the link before'],
    'delegation-parent': ['identity.delegation-parent', I, 'every link names the hash of the link before it'],
    'delegation-signature': ['identity.delegation-signature', AU, 'every link is signed by who gave it, Ed25519 and ML-DSA-65, both'],
    'delegation-scope': ['identity.delegation-scope', I, 'the scope of every link can be read and is in its normal form'],
    'delegation-window': ['identity.delegation-window', I, 'every link is valid on the verifier\'s clock and when the presentation was made'],
    'delegation-depth': ['identity.delegation-depth', I, 'every link allows as many links as come after it'],
    'delegation-narrows': ['identity.delegation-narrows', I, 'a link only narrows the one before: scope, window and depth'],
    'delegation-credential': ['identity.delegation-credential', I, 'the scope of every link covers this credential'],
    'delegation-claims': ['identity.delegation-claims', I, 'the scope of every link covers the claims disclosed'],
    'delegation-audience': ['identity.delegation-audience', I, 'the scope of every link covers the audience'],
    'delegation-revoked': ['identity.delegation-revoked', I, 'no revocation handed to the verifier, signed by the giver of a link or by the holder, has taken effect'],
    unreadable: ['identity.unreadable', I, 'every field a check reads can be read (a time is an RFC 3339 UTC time, a hash input is JSON)'],
    // 2026-10-18 (B8): the presentation commits to the request (OpenID4VP transaction_data, SD-JWT transaction_data_hashes)
    request: ['identity.request', I, 'the presentation commits to the request the verifier received: when the verifier gives the digest of its request, the signed binding carries exactly that digest (a binding without one is refused)'] } },
  // a device bundle (the manufacturer's credential for a device key, a firmware release, the ownership chain, the owner's
  // authorization, the device's fresh attestation and its AIP-23 envelope), judged with what the verifier brings: its clock, its nonce
  // and audience, the manufacturers it trusts, the recall lists, the firmware policies and the status records it read, its own
  // reading of the notarized envelope
  device: { artifacts: ['device-bundle'], sursa: 'device', reguli: {
    form: ['device.form', I, 'the file is a device bundle'],
    'manufacture-form': ['device.manufacture-form', I, 'the manufacture credential is a DeviceManufacture credential with the device id, the device key, the model and the serial in the clear'],
    'manufacturer-id': ['device.manufacturer-id', AU, 'the manufacturer id is the id derived from the manufacturer keys in the credential'],
    'manufacture-holder': ['device.manufacture-holder', AU, 'the manufacture credential is held by the manufacturer itself: ownership leaves it only by a signed transfer'],
    'manufacture-signature': ['device.manufacture-signature', AU, 'the manufacture credential is signed by the manufacturer, Ed25519 and ML-DSA-65, both (each signature in canonical base64: the same bytes in another text are not that signature; the link is exactly its statement and its signature, and the signature object exactly its members: a member more is another text of the same signed statement, and is refused)'],
    'manufacturer-trusted': ['device.manufacturer-trusted', AU, 'the manufacturer is one of the manufacturers the verifier trusts'],
    'manufacture-window': ['device.manufacture-window', I, 'the manufacture credential is valid on the verifier\'s clock'],
    'manufacture-status-list': ['device.manufacture-status-list', I, 'a current status list of the manufacturer, handed to the verifier, can be read at the credential\'s index'],
    'manufacture-revoked': ['device.manufacture-revoked', I, 'no current status list of the manufacturer recalls the manufacture credential'],
    'device-key': ['device.device-key', AU, 'the device key the manufacturer names is a canonical ML-DSA-65 public key'],
    'device-id': ['device.device-id', AU, 'the device id is the id derived from the device key'],
    'firmware-form': ['device.firmware-form', I, 'the firmware release has a model, a version, a sequence number and the digest of the image'],
    'firmware-signer': ['device.firmware-signer', AU, 'the release is signed by the manufacturer of the device, whose id is the id of its keys'],
    'firmware-signature': ['device.firmware-signature', AU, 'the release is signed by who released it, Ed25519 and ML-DSA-65, both (each signature in canonical base64: the same bytes in another text are not that signature; the link is exactly its statement and its signature, and the signature object exactly its members: a member more is another text of the same signed statement, and is refused)'],
    'firmware-model': ['device.firmware-model', I, 'the release is for the model of the device'],
    'firmware-retracted': ['device.firmware-retracted', I, 'no current firmware policy of the manufacturer retracts the release'],
    'firmware-rollback': ['device.firmware-rollback', I, 'the sequence number of the release is at or above the highest floor of the manufacturer\'s current firmware policies'],
    'firmware-software': ['device.firmware-software', I, 'the attestation handed is a Proof of Software attestation that hashes to its statementHash, is the one the release names, and lists the image digest'],
    'chain-length': ['device.chain-length', I, 'the ownership chain has at most sixty-four transfers'],
    'transfer-form': ['device.transfer-form', I, 'every link of the ownership chain is a transfer'],
    'transfer-device': ['device.transfer-device', I, 'every transfer is a transfer of this device'],
    'transfer-ids': ['device.transfer-ids', AU, 'in every transfer, the giver and the recipient carry the ids derived from their keys'],
    'transfer-from': ['device.transfer-from', AU, 'the first transfer is given by the manufacturer, every other by the recipient of the transfer before'],
    'transfer-prev': ['device.transfer-prev', I, 'every transfer carries its position and the hash of the link before it'],
    'transfer-signature': ['device.transfer-signature', AU, 'every transfer is signed by who gave it, Ed25519 and ML-DSA-65, both (each signature in canonical base64: the same bytes in another text are not that signature; the link is exactly its statement and its signature, and the signature object exactly its members: a member more is another text of the same signed statement, and is refused)'],
    'transfer-time': ['device.transfer-time', I, 'transfer times do not go backwards and none is in the verifier\'s future'],
    'authorization-form': ['device.authorization-form', I, 'the authorization names a device, an ownership head and a sorted list of action names'],
    'authorization-device': ['device.authorization-device', I, 'the authorization is for this device'],
    'authorization-owner': ['device.authorization-owner', AU, 'the authorization is granted by the current owner, whose id is the id of its keys'],
    'authorization-ownership': ['device.authorization-ownership', I, 'the authorization is given under the current ownership head'],
    'authorization-signature': ['device.authorization-signature', AU, 'the authorization is signed by who granted it, Ed25519 and ML-DSA-65, both (each signature in canonical base64: the same bytes in another text are not that signature; the link is exactly its statement and its signature, and the signature object exactly its members: a member more is another text of the same signed statement, and is refused)'],
    'authorization-window': ['device.authorization-window', I, 'the authorization is valid on the verifier\'s clock and when the device attested'],
    'authorization-action': ['device.authorization-action', I, 'the action the device asks for is one the owner granted'],
    'status-retired': ['device.status-retired', I, 'no status record read retires the device: of the manufacturer (never lifted), or of the current owner of the chain shown under any ownership head or none (it holds while the chain shown says that owner owns the device)'],
    'status-suspended': ['device.status-suspended', I, 'the record with the highest number read of the manufacturer, and of the current owner of the chain shown under any ownership head or none, does not suspend the device (of two with one number the stricter holds)'],
    'attestation-form': ['device.attestation-form', I, 'the attestation carries a nonce, an audience, a time, the firmware it runs, an ownership head and an action'],
    'attestation-key': ['device.attestation-key', AU, 'the key in the attestation is a canonical ML-DSA-65 public key and the device id is derived from it'],
    'attestation-device': ['device.attestation-device', AU, 'the attestation is by the device, and with the key, that the manufacturer certified'],
    'attestation-signature': ['device.attestation-signature', AU, 'the attestation is signed with the device key (ML-DSA-65), the signature in canonical base64; the link is exactly its statement and its signature, and the signature object exactly its members: a member more is another text of the same signed statement, and is refused'],
    audience: ['device.audience', I, 'the attestation was made for this verifier'],
    nonce: ['device.nonce', I, 'the attestation carries the nonce this verifier gave'],
    freshness: ['device.freshness', I, 'the attestation is dated no further ahead of the verifier\'s clock than its tolerance, and no longer before it than the allowed age'],
    'attestation-firmware': ['device.attestation-firmware', I, 'the firmware the device says it runs is the release shown (digest and sequence)'],
    'attestation-ownership': ['device.attestation-ownership', I, 'the attestation names the current ownership head'],
    'witness-envelope': ['device.witness-envelope', I, 'the AIP-23 envelope given is the envelope of a device attestation, hashes to its statementHash and commits to this device and this attestation'],
    'witness-time': ['device.witness-time', I, 'the attestation is not dated after the moment the verifier read its envelope on the chain (of several readings, the earliest)'],
    unreadable: ['device.unreadable', I, 'every field a check reads can be read (a time is an RFC 3339 UTC time, a hash input is JSON)'] } },
  // an SD-JWT presentation (IETF RFC 9901; enrolled 2026-10-18), judged with what the verifier brings: the issuer key it chose (a public
  // JWK; never one taken from the token), its clock, its audience and nonce, the issuer and the type it expects. The verifier stops at its
  // first refusal and names it; an integrity refusal leaves authenticity not reached, an authenticity refusal leaves integrity not reached
  sdjwt: { artifacts: ['sdjwt-presentation'], sursa: 'sdjwt', reguli: {
    form: ['sdjwt.form', I, 'the compact serialization (issuer-signed JWT ~ disclosures ~ key binding) and every JWS part can be read: three parts, canonical base64url, JSON objects, no empty disclosure; the verifier clock is a time'],
    alg: ['sdjwt.alg', AU, 'the JWS algorithm is one the verifier accepts (ES256, EdDSA, ML-DSA-65); never none'],
    typ: ['sdjwt.typ', I, 'the issuer-signed JWT carries the explicit type the verifier expects (any ...+sd-jwt by default; RFC 9901 Section 9.11) and the key binding JWT kb+jwt'],
    crit: ['sdjwt.crit', I, 'no critical header parameter (crit) is present: none is understood'],
    key: ['sdjwt.key', AU, 'the key given is a public EC, OKP or AKP JWK that can be read, and of the algorithm the JWS declares (no algorithm confusion)'],
    // 2026-10-19 (AIP-25 C1, D-535; the rule cryptopolicy.hybrid-no-single-half of AIP-25 section 5)
    'hybrid-half': ['sdjwt.hybrid-half', AU, 'with the keys of an AERE hybrid identity (Ed25519 and ML-DSA-65), the ML-DSA-65 half is judged by default; the Ed25519 half alone is judged only when the verifier asks for it (classicalHalf), and the verdict then says it is not post-quantum'],
    signature: ['sdjwt.signature', AU, 'the JWS signature verifies with that key: the issuer-signed JWT with the issuer key the verifier chose, the key binding JWT with cnf.jwk'],
    issuer: ['sdjwt.issuer', AU, 'iss is the issuer the verifier expects, when it names one'],
    'sd-alg': ['sdjwt.sd-alg', I, '_sd_alg is sha-256 (or absent), and appears only at the top level of the payload (RFC 9901 Section 4.1.1)'],
    'disclosure-form': ['sdjwt.disclosure-form', I, 'every disclosure is base64url JSON of [salt, name, value] for an object property or [salt, value] for an array element, and _sd is a list of strings'],
    'disclosure-twice': ['sdjwt.disclosure-twice', I, 'no disclosure is given twice'],
    'digest-twice': ['sdjwt.digest-twice', I, 'no digest appears more than once in the issuer-signed payload, directly or through disclosures (Section 7.1 step 4)'],
    'disclosure-name': ['sdjwt.disclosure-name', I, 'no disclosure names _sd, ..., _sd_alg or __proto__, and no claim is named __proto__'],
    'claim-conflict': ['sdjwt.claim-conflict', I, 'a disclosed claim does not already exist at its level (Section 7.1 step 3.c.ii.3)'],
    unreferenced: ['sdjwt.unreferenced', I, 'every disclosure given is referenced by a digest of the issuer-signed JWT (Section 7.1 step 5)'],
    time: ['sdjwt.time', I, 'exp, nbf and iat are numbers; exp is present when required and has not passed on the verifier clock (no allowance); nbf and iat are not ahead of it by more than the clock skew'],
    'kb-context': ['sdjwt.kb-context', I, 'the verifier gave its audience and nonce when a key binding JWT is present or required (Section 7.3 step 5.f)'],
    'kb-required': ['sdjwt.kb-required', I, 'a key binding JWT is present when the verifier requires one'],
    'kb-cnf': ['sdjwt.kb-cnf', I, 'the issuer-signed JWT names the holder key (cnf.jwk) when a key binding JWT is given'],
    'kb-claims': ['sdjwt.kb-claims', I, 'the key binding JWT carries aud, nonce, iat and sd_hash'],
    'kb-audience': ['sdjwt.kb-audience', I, 'the key binding JWT was made for this verifier (aud)'],
    'kb-nonce': ['sdjwt.kb-nonce', I, 'the key binding JWT carries the nonce this verifier gave'],
    'kb-freshness': ['sdjwt.kb-freshness', I, 'the key binding JWT was made within the allowed age of the verifier clock, and its exp and nbf, if it carries them, hold'],
    'kb-sd-hash': ['sdjwt.kb-sd-hash', I, 'sd_hash is the hash of exactly what was presented (the issuer-signed JWT and the disclosures shown)'] } },
  // an SD-JWT VC presentation (draft-ietf-oauth-sd-jwt-vc, with the Token Status List; enrolled 2026-10-18): the rules of the profile on
  // top of sdjwt; the verifier also brings the credential type it expects and the Status List Token it fetched
  'sdjwt-vc': { artifacts: ['sdjwt-vc-presentation'], sursa: 'sdjwtvc', reguli: {
    'vct-expected': ['sdjwtvc.vct-expected', I, 'the verifier names the credential type(s) it expects (expectedVct)'],
    vct: ['sdjwtvc.vct', I, 'the payload carries vct, a non-empty string (draft-ietf-oauth-sd-jwt-vc Section 2.2.2.3)'],
    'vct-mismatch': ['sdjwtvc.vct-mismatch', I, 'vct is one of the types the verifier expects'],
    'disclosed-protected': ['sdjwtvc.disclosed-protected', I, 'none of iss, nbf, exp, cnf, vct, vct#integrity, aka_vcts, status was selectively disclosed (Section 2.2.2.3)'],
    form: ['sdjwtvc.form', I, 'vct#integrity, if present, is a string; status is an object, and status.status_list carries a non-negative integer idx and a uri'],
    'status-list': ['sdjwtvc.status-list', I, 'the Status List Token handed to the verifier can be read for the uri the credential names: signed with the key given, typ statuslist+jwt, sub equal to that uri, iat present and not ahead of the clock, exp not passed, status_list with bits 1, 2, 4 or 8 and an lst that inflates'],
    'status-index': ['sdjwtvc.status-index', I, 'the index the credential names is inside the list'],
    'status-revoked': ['sdjwtvc.status-revoked', I, 'the status at that index is 0 (VALID); 1 INVALID, 2 SUSPENDED and any other value refuse'],
    'status-unjudged': ['sdjwtvc.status-unjudged', I, 'a status the credential names was judged, unless the verifier waived it (requireStatus false), in which case the verdict is PARTIAL'] } },
  // the Travel Rule between VASPs (enrolled 2026-10-18): three artifacts, each judged by the party that receives it with what it brings.
  // The beneficiary's KEM key binding with its VASP presentation, judged by the originator (its id, its nonce, its clock, the registries it
  // trusts, the status lists it holds); the sealed message, judged by the beneficiary (its id, its own KEM key pair, which decrypts, its
  // clock, its registries, its lists, its replay store); the signed receipt, judged by the originator (the message it sent, the beneficiary
  // it accepted). The VASP presentation inside is judged by the identity verifier; here it is one rule, `vasp-presentation`. The header
  // checks of a message are all made, and at any refusal among them the message is not opened: the encapsulation and the ciphertext are not reached
  'travel-rule': { artifacts: ['travel-rule-binding', 'travel-rule-message', 'travel-rule-receipt'], sursa: 'travelrule', reguli: {
    'binding-form': ['travelrule.binding-form', I, 'the binding is an aere-travel-rule-kem-binding that can be read: its KEM public keys are canonical x25519 and ml-kem-768 SPKI keys under the hybrid algorithm name, its times are RFC 3339 UTC times, its VASP keys can be read'],
    'binding-id': ['travelrule.binding-id', AU, 'the VASP id the binding names is the id derived from the VASP keys in it'],
    'binding-signature': ['travelrule.binding-signature', AU, 'the binding is signed by the VASP it names, Ed25519 and ML-DSA-65, both (purpose kem-binding)'],
    'binding-window': ['travelrule.binding-window', I, 'the binding is valid on the verifier\'s clock (validFrom .. validUntil)'],
    'vasp-presentation': ['travelrule.vasp-presentation', AU, 'the VASP credential presentation is valid for this verifier, judged by the identity verifier: issued by a registry the verifier trusts, made for the verifier (audience) with its nonce, fresh, signed by its holder, with its status read'],
    'vasp-status': ['travelrule.vasp-status', I, 'the status of the VASP credential was judged from a current status list of the registry handed to the verifier (not judged is a refusal, not "not revoked")'],
    'vasp-identity': ['travelrule.vasp-identity', AU, 'the VASP credential belongs to the identity that signed the binding or the message'],
    'vasp-claim': ['travelrule.vasp-claim', I, 'the credential says vasp: true'],
    'message-form': ['travelrule.message-form', I, 'the message is an aere-travel-rule-message (v 1) whose fields can be read (keys, times, base64 of the encapsulation and the ciphertext)'],
    'message-id': ['travelrule.message-id', AU, 'the originator id the message names is the id derived from the originator keys in it'],
    'message-signature': ['travelrule.message-signature', AU, 'the message (its header and its ciphertext) is signed by the originator it names, Ed25519 and ML-DSA-65, both (purpose travel-rule)'],
    'message-recipient': ['travelrule.message-recipient', I, 'the message is addressed to this VASP (to.id)'],
    'message-kem-keys': ['travelrule.message-kem-keys', I, 'the message is sealed to this VASP\'s KEM public keys (to.kem)'],
    'message-freshness': ['travelrule.message-freshness', I, 'the message was made within the allowed age of the verifier\'s clock, in both directions (a clock that cannot be read refuses)'],
    'replay-store': ['travelrule.replay-store', I, 'the verifier brought a replay store (an object with has and add that keeps the message ids at least the allowed age); without one nothing is opened'],
    replay: ['travelrule.replay', I, 'the message id was not received before'],
    'kem-alg': ['travelrule.kem-alg', I, 'the encapsulation is x25519+ml-kem-768 with a 32-byte ephemeral X25519 key'],
    'kem-open': ['travelrule.kem-open', I, 'the ephemeral X25519 key and the ML-KEM-768 ciphertext open with the verifier\'s private KEM keys'],
    ciphertext: ['travelrule.ciphertext', I, 'the AES-256-GCM ciphertext authenticates under the key derived from both shared secrets and the header (the header is the additional authenticated data and is in the key derivation)'],
    'receipt-form': ['travelrule.receipt-form', I, 'the receipt is an aere-travel-rule-receipt that can be read'],
    'receipt-from': ['travelrule.receipt-from', AU, 'the receipt is from the beneficiary the originator accepted, whose id is the id of its keys'],
    'receipt-signature': ['travelrule.receipt-signature', AU, 'the receipt is signed by that beneficiary, Ed25519 and ML-DSA-65, both (purpose travel-rule-receipt)'],
    'receipt-message': ['travelrule.receipt-message', I, 'the receipt names this message: its id and the hash of its signed header and ciphertext'] } },
  // compliance without surveillance (enrolled 2026-10-18): a presentation of a credential judged against the verifier's policy (the issuers
  // it believes, the claims it requires), with the verifier's audience, nonce and clock (all required) and the status lists and revocations
  // it holds. The presentation itself is judged by the identity verifier; here it is one rule. An invalid presentation establishes no
  // claim, so every rule of the policy is reported not met as well
  compliance: { artifacts: ['compliance-presentation'], sursa: 'compliance', reguli: {
    presentation: ['compliance.presentation', AU, 'the presentation is valid for this verifier, judged by the identity verifier with the policy\'s trusted issuers, this audience and nonce, the policy\'s allowed age, the status lists and revocations handed'],
    status: ['compliance.status', I, 'the credential status was judged from a current status list of the issuer handed to the verifier, when the policy requires it (requireStatus, true by default)'],
    rule: ['compliance.rule', I, 'every rule of the policy (equals, in, notIn, atLeast, present) holds on the claims the presentation establishes (the plain claims and the disclosed ones)'] } },
  // the operation log of a machine (enrolled 2026-10-20, B7): the records its device key signed over time, rooted in the manufacture
  // credential of its first key, with anchor envelopes, judged with what the verifier brings: its clock (and the tolerance of it), the
  // manufacturers it trusts, the recall lists and the manufacturer's status records it read, its own readings of the notarized anchors and of
  // the blocks the records name, and records of the machine it holds from elsewhere. The verifier makes every check of each record it reaches
  // and names every rule that refused; the log is accepted up to the first record a rule refuses, and the records after it are not judged
  'device-operation': { artifacts: ['device-operation-log'], sursa: 'operation', reguli: {
    form: ['operation.form', I, 'the file is an operation log of 1 to 16 manufacture credentials, a list of records and a list of anchors, with nothing else beside them'],
    identity: ['operation.identity', AU, 'the manufacture credential of each key is accepted by the device verifier (signature, ids, trusted manufacturer, recall list, device key); its validity window is judged at the time of each record'],
    'record-form': ['operation.record-form', I, 'every record is exactly { statement, signature } with v, kind, deviceId, seq, prev, at (an RFC 3339 UTC time from 1970), state, counter, measurement, after and next, in their forms'],
    'record-key': ['operation.record-key', AU, 'every record is signed by the key in force at its position (the first key, then the key each rotation names)'],
    'record-signature': ['operation.record-signature', AU, 'every record verifies with its device key (ML-DSA-65, the domain of operation records), the signature exactly { alg, value } in canonical base64'],
    'record-seq': ['operation.record-seq', I, 'every record carries its position'],
    'record-prev': ['operation.record-prev', I, 'every record names the hash of the one before it, and the first the hash of the manufacture credential of the first key'],
    'record-time': ['operation.record-time', I, 'record times do not go back, and none is ahead of the verifier\'s clock by more than its tolerance'],
    'record-counter': ['operation.record-counter', I, 'the counter does not go down'],
    'key-window': ['operation.key-window', I, 'every record is dated inside the validity of its key\'s manufacture credential (its start with the tolerance of the verifier\'s clock, its last instant inside)'],
    'key-retired': ['operation.key-retired', I, 'no record is dated at or after the manufacturer retired its key (a retirement whose date cannot be read holds from the start)'],
    rotation: ['operation.rotation', AU, 'a rotation names a key that the next manufacture credential of the log certifies, from the same manufacturer, for the same model and serial, another key, with its device id derived from it'],
    'anchor-envelope': ['operation.anchor-envelope', I, 'every anchor is an AIP-23 time attestation whose hash reproduces, about a record of this log, with that record\'s device as its source'],
    'witness-time': ['operation.witness-time', I, 'no record is dated after its anchor was already on the chain, in the verifier\'s earliest reading'],
    'beacon-hash': ['operation.beacon-hash', I, 'a block a record names, when the verifier read it, carries the hash the record names'],
    'beacon-time': ['operation.beacon-time', I, 'no record is dated before the block it names existed, in the verifier\'s reading'],
    equivocation: ['operation.equivocation', I, 'no record handed to the verifier beside the log is another record of the same key for a position of the log'] } },
  // the reputation of a machine (enrolled 2026-10-20, B7): a statement of the figures the published formula aere-device-reputation/1 gives for
  // the facts of an operation log and the parameters chosen, checked by computing them again. It carries no signature of its own
  'device-reputation': { artifacts: ['device-reputation'], sursa: 'reputation', reguli: {
    form: ['reputation.form', I, 'the input is exactly { facts, params, claimed }, and the facts and the parameters are of the form the formula reads (every time a whole number of milliseconds up to 2^52, windows from 1 s to 366 days, at most 100,000 of them)'],
    figures: ['reputation.figures', I, 'the stated reputation is exactly what the formula gives for these facts and parameters, figures and evidence alike'] } },
};
/**
 * The FAILED sites of verify-proof's `finality` level, classified. `fragment` must appear on exactly one such source line; `re`
 * matches the detail the verifier prints there; `level` is where the suite reports it. Only the last one is reachable by an honest
 * endpoint (a claim that is not on chain); the others need an endpoint that lies or a chain whose anchor does not verify.
 */
export const FINALITY_SITES = [
  { fragment: 'most recent anchor did not verify', re: /^the chain's most recent anchor did not verify/, level: 'finality' },
  { fragment: 'the header the endpoint served for block', re: /^the header the endpoint served for block/, level: 'anchoring' },
  { fragment: 'has no account at', re: /has no account at/, level: 'anchoring' },
  { fragment: 'is not the AereNotary contract', re: /is not the AereNotary contract/, level: 'anchoring' },
  { fragment: 'the Merkle proof for block', re: /^the Merkle proof for block/, level: 'anchoring' },
  { fragment: 'not notarized:', re: /^not notarized:/, level: 'anchoring', reachable: true },
];
/**
 * What the identity verifier leaves UNJUDGED, by the cause it names -> [level, cause of the suite], or null when nothing the artifact
 * claims is left unmeasured. A check that needs something the verifier did not bring (its audience, its nonce, the issuers it trusts)
 * or a status list the credential names and nobody read leaves the verdict PARTIAL. Not PARTIAL: a credential that names no status
 * list; a revocation that cannot be attributed to the giver of a link or to the holder (ignored); a delegation chain judged with no
 * revocation handed (a verifier applies the revocations it is given; VALID does not say that none exists).
 */
export const NEJUDECATE_IDENTITY = { 'issuer-trust': ['authenticity', 'not-supplied'], audience: ['integrity', 'not-supplied'], nonce: ['integrity', 'not-supplied'], 'status-unread': ['integrity', 'claim-not-checked'],
  'status-none': null, 'revocation-ignored': null, 'revocations-none': null,
  // 2026-10-18: the binding commits to a request and the verifier gave none: what it was signed for is not judged (PARTIAL), like the
  // audience and the nonce. A binding with no request, judged by a verifier that gives none, has no request row at all.
  request: ['integrity', 'not-supplied'] };
/**
 * What the device verifier leaves UNJUDGED, by the cause it names -> [level, cause of the suite], or null when nothing the artifact
 * claims is left unmeasured. A link that is not in the bundle, something of the verifier that was not brought (its nonce, its
 * audience, the manufacturers it trusts) and a registry nobody read (the recall list, the firmware policy, the status records, the
 * notarization the envelope claims) leave the verdict PARTIAL; so does a firmware policy, a recall list or a status record that is
 * signed by who may give it and cannot be read, a status record of ANOTHER manufacturer the verifier trusts (not applied, and not
 * judged), anything handed to the verifier in another shape than the one it reads or beyond the number of things it judges, and a
 * hardware root, which this verifier cannot check. Not PARTIAL, and NAMED by the verifier (the adapter puts them in the reason of the
 * integrity level): a credential that names no recall list; a status record of somebody who is not the manufacturer, the current
 * owner or an owner before it; a status record of a PREVIOUS owner, which does not bind the owner of now; a status record dated in the
 * verifier's future, which is not in effect yet.
 * The adapter requires that the non-null causes are exactly the ones the module itself declares as keeping the verdict from VALID.
 */
export const NEJUDECATE_DEVICE = { 'manufacture-missing': ['integrity', 'not-supplied'], 'manufacturer-trust': ['authenticity', 'not-supplied'], 'manufacture-status-none': null, 'manufacture-status-unread': ['integrity', 'claim-not-checked'],
  'firmware-missing': ['integrity', 'not-supplied'], 'firmware-policy-unread': ['integrity', 'claim-not-checked'], 'software-unread': ['integrity', 'claim-not-checked'], 'ownership-unrooted': ['integrity', 'not-supplied'],
  'authorization-missing': ['integrity', 'not-supplied'], 'status-unread': ['integrity', 'claim-not-checked'], 'status-other-manufacturer': ['integrity', 'claim-not-checked'], 'status-ignored': null, 'status-prior-ownership': null, 'status-future': null,
  'attestation-missing': ['integrity', 'not-supplied'], audience: ['integrity', 'not-supplied'], nonce: ['integrity', 'not-supplied'],
  'hardware-root': ['authenticity', 'unmeasurable'], 'witness-unread': ['anchoring', 'claim-not-checked'] };
/**
 * What the compliance verifier leaves UNJUDGED: the causes of the identity verifier it runs (its own audience, nonce and trusted issuers are
 * always supplied, so only the status and revocation causes can occur), mapped like NEJUDECATE_IDENTITY. A status list the credential
 * names and nobody read is a claim not checked (PARTIAL) only when the policy waived the status; when it requires it, the verifier refuses.
 */
export const NEJUDECATE_COMPLIANCE = { 'status-unread': ['integrity', 'claim-not-checked'], 'status-none': null, 'revocation-ignored': null, 'revocations-none': null, request: ['integrity', 'not-supplied'] };
/**
 * What the operation verifier leaves UNJUDGED (2026-10-20), by the cause it names -> [level, cause of the suite], or null when the verifier
 * NAMES the cause and its verdict stands. PARTIAL: the manufacturers it trusts not brought, a recall list or the manufacturer's registry not
 * read (or a record in it that cannot be read, or a retirement signed by ANOTHER manufacturer the verifier trusts), a hardware root, a log
 * with no record or with more records than are judged, records beyond the log shown, records of a retired key that no anchor read shows
 * existed before the retirement, a notarization an anchor claims and the verifier did not read. Named, not PARTIAL (the adapter puts them in
 * the reason of the integrity level): a credential that names no recall list, a retirement dated in the verifier's future, a block a record
 * names that the verifier did not read, times no witness bounds, records beside the log that are not of its keys, a key used after the log
 * rotated away from it or after its manufacturer retired it, records after a refused one.
 * The adapter requires that the non-null causes are exactly the ones the module itself declares as keeping the verdict from VALID.
 */
export const NEJUDECATE_OPERATION = { 'manufacturer-trust': ['authenticity', 'not-supplied'], 'manufacture-status-unread': ['integrity', 'claim-not-checked'], 'manufacture-status-none': null,
  'hardware-root': ['authenticity', 'unmeasurable'], 'status-unread': ['integrity', 'claim-not-checked'], 'status-other-manufacturer': ['integrity', 'claim-not-checked'], 'status-future': null,
  'records-missing': ['integrity', 'incomplete'], 'records-unread': ['integrity', 'unmeasurable'], 'records-beyond': ['integrity', 'incomplete'], 'retired-unwitnessed': ['anchoring', 'unwitnessed'],
  'witness-unread': ['anchoring', 'claim-not-checked'], 'beacon-unread': null, 'time-unwitnessed': null, 'other-ignored': null, 'rotated-key-used': null, 'retired-key-used': null, 'after-refusal': null };
/** Verifiers published beside these that the suite does NOT enrol yet, with the pattern that counts their refusal sites. Empty since
 * 2026-10-18: the Travel Rule and the compliance verifiers, the last two of the identity component, are enrolled above. */
export const NEINROLATE = [];

/** public rule id -> { verifier, source, level, says } for every mapped rule */
export function hartaPublica() {
  const h = {};
  for (const [v, d] of Object.entries(VERIFICATOARE)) for (const [src, [id, level, says]] of Object.entries(d.reguli)) h[id] = { verifier: v, source: src, level, says };
  return h;
}
/** source rule ids of a verifier -> public ids */
export const public_ = (verifier, surse) => [...new Set(surse.map((s) => { const r = VERIFICATOARE[verifier].reguli[s]; if (!r) throw new Error(`${verifier}: the verifier named a rule this suite does not map: ${s}`); return r[0]; }))].sort();

/**
 * Derives the rule table from the code. Returns { tabel, probleme, nemasurat }: `probleme` are refusals (a rule declared and not
 * marked, marked and not declared, declared and not mapped, mapped and not declared, an unclassified finality site); `nemasurat`
 * names a verifier whose source could not be read here. `cai` substitutes the file of a module (the probe's control derives from a
 * planted copy to show that a rule added to a verifier and not mapped here is refused).
 */
export async function deriva({ cai = {} } = {}) {
  const probleme = [], nemasurat = []; const tabel = { v: 1, kind: 'aere-conformance-rules', levels: LEVELS, verifiers: {}, notEnrolled: [] };
  for (const [v, d] of Object.entries(VERIFICATOARE)) {
    const rules = []; let declared = [], sites = {}, extra = {};
    if (d.sursa === 'verify-proof') {
      if (!fs.existsSync(VERIFY_PROOF)) { nemasurat.push(`${v}: the reference verifier is not at ${VERIFY_PROOF} (AERE_VERIFY_PROOF=<verify-proof.mjs>)`); continue; }
      const linii = fs.readFileSync(VERIFY_PROOF, 'utf8').split('\n').filter((l) => /level\('[a-z]+',[^;]*'FAILED'/.test(l) && !/^\s*\/\//.test(l));
      for (const l of linii) for (const m of l.matchAll(/level\('([a-z]+)',[^;]*?'FAILED'/g)) sites[m[1]] = (sites[m[1]] || 0) + 1;
      declared = Object.keys(sites);
      const fin = linii.filter((l) => /level\('finality'/.test(l));
      for (const s of FINALITY_SITES) { const n = fin.filter((l) => l.includes(s.fragment)).length; if (n !== 1) probleme.push(`${v}: the finality site "${s.fragment}" appears on ${n} FAILED lines of the verifier (expected 1)`); }
      if (fin.length !== FINALITY_SITES.length) probleme.push(`${v}: the verifier has ${fin.length} FAILED sites at its finality level, the suite classifies ${FINALITY_SITES.length}`);
      extra = { finalitySites: FINALITY_SITES.map((s) => ({ site: s.fragment, level: s.level, reachableWithAnHonestEndpoint: !!s.reachable })) };
    } else {
      const p = cai[d.sursa] || fileURLToPath(MODULE[d.sursa].url); const src = fs.readFileSync(p, 'utf8'); const M = await import(pathToFileURL(p).href);
      if (!Array.isArray(M.REGULI)) { probleme.push(`${v}: the module does not export REGULI`); continue; }
      declared = [...M.REGULI];
      const ap = APEL[d.sursa];
      for (const m of src.matchAll(ap ? ap.re : /\/\*PAZA:([a-z-]+)\*\//g)) sites[m[1]] = (sites[m[1]] || 0) + 1;
      for (const r of declared) if (!sites[r]) probleme.push(`${v}: rule ${r} is declared and no ${ap ? 'refusal names it' : 'check carries its marker'}`);
      for (const r of Object.keys(sites)) if (!declared.includes(r)) probleme.push(`${v}: a ${ap ? 'refusal names' : 'check is marked'} ${r}, a rule the module does not declare`);
      if (ap) for (const r of declared) if (ap.planteaza(src, r) === null) probleme.push(`${v}: the refusal helper is not where the planting expects it`);
      extra = { marked: ap ? 'at the refusal helper' : 'by a marker on every check' };
    }
    for (const r of declared) if (!d.reguli[r]) probleme.push(`${v}: the verifier names rule ${r} and the suite does not map it (a new rule needs a public id, a level and a vector)`);
    for (const r of Object.keys(d.reguli)) if (!declared.includes(r)) probleme.push(`${v}: the suite maps rule ${r}, which the verifier no longer names`);
    for (const [src, [id, level, says]] of Object.entries(d.reguli)) rules.push({ id, source: src, level, sites: sites[src] || 0, says });
    tabel.verifiers[v] = { artifacts: d.artifacts, rules, ...extra };
  }
  for (const n of NEINROLATE) {
    let sitesN = 0, citit = true;
    for (const u of n.files) { const p = fileURLToPath(u); if (!fs.existsSync(p)) { citit = false; continue; } sitesN += (fs.readFileSync(p, 'utf8').match(n.re) || []).length; }
    tabel.notEnrolled.push({ verifier: n.name, refusalSites: citit ? sitesN : null, why: n.why });
    if (citit && sitesN === 0) probleme.push(`not enrolled ${n.name}: the pattern that counts its refusal sites finds none (the pattern is stale)`);
  }
  return { tabel, probleme, nemasurat };
}
