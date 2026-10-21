'use strict';
// Proba "Proof of everything": pentru FIECARE fel construieste un plic, il verifica cu ACELASI verificator AIP-23 (zero cod nou), si
// controale negative: continut atins dupa hash -> INVALID; camp obligatoriu lipsa -> eroare la constructie; niciun continut brut in plic.
//   node proba-proof-kinds.mjs -> 0 toate cum trebuia, 1 altfel

import fs from 'node:fs'; import crypto from 'node:crypto'; import os from 'node:os'; import path from 'node:path';
import { execFileSync } from 'node:child_process'; import { fileURLToPath } from 'node:url';
import { buildProof, KINDS, SCHEME, AGENT_WITNESS_CHECKPOINT } from './proof-kinds.mjs';

const AICI = path.dirname(fileURLToPath(import.meta.url));
const VERIFY = process.env.AERE_VERIFY_PROOF ? path.resolve(process.env.AERE_VERIFY_PROOF) : path.resolve(AICI, '..', 'aere-proof-protocol', 'verify.mjs');
if (!fs.existsSync(VERIFY)) { console.log(`NEMASURAT: verificatorul AIP-23 nu e la ${VERIFY}; dati AERE_VERIFY_PROOF (verify-proof.mjs servit la aere.network/tools, cu fisierele de langa el si npm install facut acolo; vezi README.md)`); process.exit(2); }
const T = fs.mkdtempSync(path.join(os.tmpdir(), 'pk-'));
let rele = 0; const cer = (n, c) => { console.log(`  [${c ? 'OK  ' : 'RAU '}] ${n}`); if (!c) rele++; };
function verdict(plicPath) { try { return JSON.parse(execFileSync(process.execPath, [VERIFY, plicPath, '--json'], { encoding: 'utf8' })).verdict; } catch (e) { try { return JSON.parse((e.stdout || '')).verdict; } catch { return '?'; } } }

// intrari de proba pentru fiecare fel (continut brut, ca sa verific ca nu se scurge)
const BRUT = 'CONTINUT-BRUT-BRUT-42';
const DB = 'db-password';   // numele unui secret din intrarea fixa a felului secret-access (un NUME, nu o valoare)
const INTRARI = {
  data: { name: 'raport.csv', content: BRUT, createdAt: '2026-09-26T09:00:00Z' },
  execution: { program: 'aere-node', input: BRUT, output: BRUT + 'o', exitCode: 0, createdAt: '2026-09-26T09:00:00Z' },
  identity: { subjectId: 'agent-1', publicKey: BRUT, method: 'ml-dsa-65', createdAt: '2026-09-26T09:00:00Z' },
  compliance: { subject: 'org-x', policy: 'pq-ready', result: 'pass', evidence: BRUT, createdAt: '2026-09-26T09:00:00Z' },
  runtime: { host: 'h1', artifactContent: BRUT, attested: BRUT, matches: true, createdAt: '2026-09-26T09:00:00Z' },
  location: { subject: 'srv-eu', region: 'eu-central', evidence: BRUT, createdAt: '2026-09-26T09:00:00Z' },
  device: { deviceId: 'dev-9', attestation: BRUT, publicKey: BRUT, posture: 'secure-boot', createdAt: '2026-09-26T09:00:00Z' },
  payment: { from: '0xa', to: '0xb', amount: '100', asset: 'AERE', tx: BRUT, createdAt: '2026-09-26T09:00:00Z' },
  ownership: { owner: '0xowner', assetId: 'nft-7', asset: BRUT, createdAt: '2026-09-26T09:00:00Z' },
  time: { subject: BRUT, source: 'aere-anchor', at: '2026-09-26T09:00:00Z', createdAt: '2026-09-26T09:00:00Z' },
  block: { blockHash: '0x' + 'ab'.repeat(32), stateRoot: '0x' + 'cd'.repeat(32), anchorHeight: 20255488, certificateDigest: '0x' + 'ef'.repeat(32), createdAt: '2026-09-26T09:00:00Z' },
  authorization: { grantor: 'org-x', grantee: 'agent-7', scope: 'payments:send<=100', policy: BRUT, expiresAt: '2026-12-31T00:00:00Z', createdAt: '2026-09-28T09:00:00Z' },
  settlement: { chainId: 2800, txHash: '0x' + '12'.repeat(32), blockHash: '0x' + '34'.repeat(32), from: '0xa', to: '0xb', amount: '100', asset: 'AERE', instruction: BRUT, createdAt: '2026-09-28T09:00:00Z' },
  provenance: { subject: BRUT, parents: [BRUT + '1', BRUT + '2'], process: BRUT + 'p', actor: 'build-bot', createdAt: '2026-09-28T09:00:00Z' },
  'secret-access': { service: 'https://secrets.example', secret: DB, version: 2, operation: 'get', verdict: 'allowed', rules: [], grant: 'deployers', holder: 'aere-id:' + '0'.repeat(40), presenter: 'aere-id:' + '1'.repeat(40), presentation: BRUT, policy: BRUT + 'pol', createdAt: '2026-10-18T09:00:00Z' },
  // 2026-10-19 (B3): capul de jurnal al martorului gazduit al agentilor (radacina si capul de dinainte sunt deja hash-uri de 32 de octeti)
  'agent-witness-checkpoint': { root: '0x' + '5a'.repeat(32), previous: '0x' + '6b'.repeat(32), log: 'aere-agent-witness/28001', witness: 'aere-witness:' + '7c'.repeat(20), chainId: 28001, treeSize: 3, maxMergeDelay: 1800, createdAt: '2026-10-19T09:00:00Z' },
};

try {
  cer('schema acopera cele 16 feluri (10 + bloc + autorizare, decontare, provenienta + acces la secret + capul martorului agentilor)', KINDS.length >= 16 && ['authorization', 'settlement', 'provenance', 'secret-access', 'agent-witness-checkpoint'].every((k) => KINDS.includes(k)));
  for (const k of KINDS) {
    // fiecare fel se judeca separat: un fel care nu se mai poate construi e un RAU numit, nu o exceptie care opreste proba (2026-09-28)
    let plic; try { plic = buildProof(k, INTRARI[k]); } catch (e) { cer(`${k}: constructia a cazut (${e.message})`, false); continue; }
    const f = path.join(T, k + '.json'); fs.writeFileSync(f, JSON.stringify(plic, null, 1));
    const v = verdict(f);
    const faraBrut = !JSON.stringify(plic).includes(BRUT);
    cer(`${k}: verificatorul AIP-23 il valideaza si nu contine continut brut`, v === 'VALID' && faraBrut);
  }
  // CONTROL NEGATIV 1: statement atins dupa hash -> INVALID (pe 'data')
  const p = buildProof('data', INTRARI.data); p.statement.name = 'ALTCEVA';
  const fr = path.join(T, 'rau.json'); fs.writeFileSync(fr, JSON.stringify(p, null, 1));
  cer('CONTROL: statement schimbat dupa hash -> INVALID', verdict(fr) === 'INVALID');
  // CONTROL NEGATIV 2: camp obligatoriu lipsa -> eroare la constructie
  let aAruncat = false; try { buildProof('data', { name: 'x', createdAt: '2026-09-26T09:00:00Z' }); } catch { aAruncat = true; }
  cer('CONTROL: camp obligatoriu lipsa (sha256) -> eroare la constructie', aAruncat);
  // CONTROL NEGATIV 3: fel necunoscut -> eroare
  let aAruncat2 = false; try { buildProof('inexistent', { createdAt: '2026-09-26T09:00:00Z' }); } catch { aAruncat2 = true; }
  cer('CONTROL: fel necunoscut -> eroare', aAruncat2);
  // 2026-09-28: felurile noi isi refuza formele gresite la constructie, nu produc un plic gresit
  const arunca = (f) => { try { f(); return false; } catch { return true; } };
  cer('CONTROL: decontare cu txHash care nu e hash de 32 de octeti -> eroare', arunca(() => buildProof('settlement', { ...INTRARI.settlement, txHash: '0x1234' })));
  cer('CONTROL: provenienta cu lista de parinti goala -> eroare', arunca(() => buildProof('provenance', { ...INTRARI.provenance, parents: [] })));
  cer('CONTROL: autorizare fara scope -> eroare', arunca(() => buildProof('authorization', { ...INTRARI.authorization, scope: undefined })));
  const pv = buildProof('provenance', INTRARI.provenance);
  cer('provenienta: fiecare parinte e digestul continutului lui, in ordine', pv.statement.parents.length === 2 && pv.statement.parents[0] === '0x' + crypto.createHash('sha256').update(BRUT + '1', 'utf8').digest('hex'));
  // OCTETII unui Buffer (2026-09-27): digestul continutului dat ca Buffer = sha256 al octetilor (cel pe care il reface sha256sum pe
  // fisier) = digestul aceluiasi continut dat ca sir. Pana azi un Buffer se hashuia ca JSON {"type":"Buffer",...}.
  const oct = Buffer.from('ARTEFACT-DESFASURAT-\u0000\u00ff', 'latin1');
  const asteptat = '0x' + crypto.createHash('sha256').update(oct).digest('hex');
  const pb = buildProof('data', { name: 'a', content: oct, createdAt: '2026-09-26T09:00:00Z' });
  const pu = buildProof('data', { name: 'a', content: new Uint8Array(oct), createdAt: '2026-09-26T09:00:00Z' });
  const ps = buildProof('data', { name: 'a', content: 'abc', createdAt: '2026-09-26T09:00:00Z' });
  cer('Buffer/Uint8Array: digestul = sha256 al octetilor (reproductibil cu sha256sum)', pb.statement.sha256 === asteptat && pu.statement.sha256 === asteptat);
  cer('sirurile raman ca inainte (vectorii publicati neschimbati)', ps.statement.sha256 === '0x' + crypto.createHash('sha256').update('abc', 'utf8').digest('hex'));
  // 2026-10-18 (revizuirea adversariala B8): VOCABULARUL felului secret-access. Un plic cu verdictul "banana" era VALID la verificator.
  const SA = INTRARI['secret-access'];
  const rele8b = [['verdict', 'banana'], ['operation', 'fly'], ['rules', 'nu-e-lista'], ['version', -5], ['holder', 'oricine'], ['grant', 42], ['presenter', { x: 1 }], ['createdAt', 'ieri'], ['secret', '../x'], ['judged', [{ grant: 'g' }]], ['claimedPresenter', 'aere-id:XY']]
    .filter(([c, v]) => !arunca(() => buildProof('secret-access', { ...SA, [c]: v })));
  cer('CONTROL: acces la secret cu valori in afara vocabularului (verdict banana, operatie fly, rules sir, version -5, holder oricine, ...) -> eroare la constructie' + (rele8b.length ? ': construite ' + rele8b.map(([c]) => c).join(', ') : ''), rele8b.length === 0);
  const nou = buildProof('secret-access', { ...SA, verdict: 'failed', rules: ['storage'], requestHash: '0x' + 'ab'.repeat(32), claimedPresenter: 'aere-id:' + '2'.repeat(40), judged: [{ grant: 'admin', rules: ['rule'] }] });
  const vechi = buildProof('secret-access', SA);
  cer('acces la secret: requestHash, claimedPresenter, judged si verdictul failed se construiesc; fara ele declaratia are exact campurile de dinainte, in ordinea lor',
    nou.statement.requestHash === '0x' + 'ab'.repeat(32) && nou.statement.verdict === 'failed' && Object.keys(vechi.statement).join(',') === 'v,kind,presentationHash,policyHash,service,secret,version,operation,verdict,rules,grant,holder,presenter,createdAt');
  cer('vocabularul e numai al felurilor secret-access si agent-witness-checkpoint (celelalte se construiesc exact ca ieri)', KINDS.filter((k) => SCHEME[k].valori).join(',') === 'secret-access,agent-witness-checkpoint');
  // 2026-10-19 (B3): capul martorului agentilor: radacina trebuie sa fie deja un hash de 32 de octeti (nu se hashuieste), primul cap nu are
  // `previous`, iar ordinea campurilor e cea a constructorului (semnatura martorului e peste exact acest text)
  const AW = INTRARI['agent-witness-checkpoint'];
  const primul = buildProof('agent-witness-checkpoint', { ...AW, previous: undefined });
  cer('CONTROL: capul martorului cu radacina care nu e hash de 32 de octeti, sau fara maxMergeDelay -> eroare; primul cap fara previous; campurile in ordinea constructorului',
    arunca(() => buildProof('agent-witness-checkpoint', { ...AW, root: 'radacina' })) && arunca(() => buildProof('agent-witness-checkpoint', { ...AW, maxMergeDelay: undefined }))
    && !('previous' in primul.statement) && Object.keys(buildProof('agent-witness-checkpoint', AW).statement).join(',') === 'v,kind,root,previous,log,witness,chainId,treeSize,maxMergeDelay,createdAt');
  // 2026-10-19 (revizia adversariala B3, constatarea 8): VOCABULARUL capului martorului, scris o data (AGENT_WITNESS_CHECKPOINT) si importat si
  // de judecatorul martorului (verificaPunct). Pana azi treeSize "5", maxMergeDelay 0 sau witness "x" se construiau si erau VALID la verificator.
  const releAW = [['treeSize', '5'], ['treeSize', 0], ['chainId', '28001'], ['chainId', 0], ['maxMergeDelay', 0], ['maxMergeDelay', 1.5], ['witness', 'x'], ['witness', 'aere-witness:' + 'AB'.repeat(20)],
    ['log', ''], ['log', 'cu spatiu'], ['createdAt', 'ieri']].filter(([c, v]) => !arunca(() => buildProof('agent-witness-checkpoint', { ...AW, [c]: v })));
  cer('CONTROL: capul martorului cu valori in afara vocabularului (treeSize "5" sau 0, chainId "28001" sau 0, maxMergeDelay 0 sau 1.5, witness "x" sau cu majuscule, log gol sau cu spatiu, createdAt "ieri") -> eroare la constructie' + (releAW.length ? ': construite ' + releAW.map(([c, v]) => c + '=' + JSON.stringify(v)).join(', ') : ''), releAW.length === 0);
  cer('capul martorului: vocabularul e chiar obiectul exportat (AGENT_WITNESS_CHECKPOINT.valori), pe care il importa judecatorul martorului; valorile bune se construiesc octet cu octet ca ieri',
    SCHEME['agent-witness-checkpoint'].valori === AGENT_WITNESS_CHECKPOINT.valori && Object.isFrozen(AGENT_WITNESS_CHECKPOINT.valori) && buildProof('agent-witness-checkpoint', AW).statementHash === '0x' + crypto.createHash('sha256').update(JSON.stringify({ v: 1, kind: 'aere-proof-of-agent-witness-checkpoint', root: AW.root, previous: AW.previous, log: AW.log, witness: AW.witness, chainId: AW.chainId, treeSize: AW.treeSize, maxMergeDelay: AW.maxMergeDelay, createdAt: AW.createdAt }), 'utf8').digest('hex'));
} finally { fs.rmSync(T, { recursive: true, force: true }); }
const total = KINDS.length + 16;
console.log(`\nProof of everything: ${total - rele}/${total} cum trebuia (${KINDS.length} feluri + 9 controale negative + acoperire + Buffer + parinti + campurile noi + doua vocabulare + capul martorului)`);
process.exit(rele ? 1 : 0);
