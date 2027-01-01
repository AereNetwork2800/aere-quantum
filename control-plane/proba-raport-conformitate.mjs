// Proba raportului de conformitate post-cuantica (raport-conformitate.mjs), pe iesirile REALE ale producatorilor, nu pe o fixtura
// scrisa in forma presupusa (lectia din 27 sept: consola, planificatorul si verificatorul tradus au iesit verzi pe forme inventate):
//  - inventarul: crypto-inventory rulat prin control-plane.mjs --json pe un dosar temporar cu un certificat RSA facut de openssl si un
//    fisier de cod care cere ECDH si o semnatura RSA;
//  - scanarea: constatari cu id-urile, severitatile si titlurile EXTRASE din sursa scanerului (readiness-service.mjs, apelurile add()).
// Plus plicul AIP-23 trecut prin verificatorul de referinta publicat, si controale negative (raport atins, inventar numai PQ, risc).
//   node cloud-gateway/control-plane/proba-raport-conformitate.mjs    -> 0 toate cum trebuia, 1 altfel, 2 NEMASURAT (producator nepornit)
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
// AERE_RAPORT_MODUL: numai pentru controlul negativ (control-negativ-raport-conformitate.mjs: o copie plantata, langa original)
const { raportConformitate, verificaRaport, verificaDerivarea, natura, clasaParametrilor, sha256Canonic } = await import(process.env.AERE_RAPORT_MODUL || './raport-conformitate.mjs');
import { planeaza } from './plan-migrare.mjs';

const AICI = path.dirname(fileURLToPath(import.meta.url));
const RAD = path.resolve(AICI, '..', '..');
// verificatorul AIP-23: AERE_VERIFY_PROOF, sau cel din depozitul de dezvoltare
const VERIFY = process.env.AERE_VERIFY_PROOF ? path.resolve(process.env.AERE_VERIFY_PROOF) : path.join(RAD, 'verificator-falcon', 'verify-proof.mjs');
if (!fs.existsSync(VERIFY)) { console.log(`NEMASURAT: verificatorul AIP-23 nu e la ${VERIFY}; dati AERE_VERIFY_PROOF (de ex. verify-proof.mjs din aere-node/tools)`); process.exit(2); }
let rele = 0, n = 0;
const cer = (nume, ok, extra = '') => { n++; console.log(`  [${ok ? 'OK  ' : 'RAU '}] ${nume}${extra ? ' (' + extra + ')' : ''}`); if (!ok) rele++; };
const nemasurat = (m) => { console.log('NEMASURAT: ' + m); process.exit(2); };

// ---- producatorul 1: inventarul real, pe material facut acum
const T = fs.mkdtempSync(path.join(os.tmpdir(), 'raport-conf-'));
let plan;
try {
  try {
    execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', path.join(T, 'api.key'), '-out', path.join(T, 'api.crt'),
      '-days', '800', '-subj', '/CN=api.intern'], { stdio: 'ignore' });
  } catch (e) { nemasurat('openssl nu a putut face certificatul de proba: ' + e.message); }
  fs.writeFileSync(path.join(T, 'serviciu.js'), "const crypto = require('crypto');\nconst e = crypto.createECDH('prime256v1');\nconst s = crypto.sign('RSA-SHA256', Buffer.from('x'), cheie);\n");
  // 2026-10-18 (libsignal): acelasi schimb de cheie intr-un fisier de TEST nu e "expus azi" (cheia nu protejeaza nimic) si se numara separat
  fs.mkdirSync(path.join(T, 'tests'));
  fs.writeFileSync(path.join(T, 'tests', 'serviciu.test.js'), "const crypto = require('crypto');\nconst e = crypto.createECDH('prime256v1');\n");
  const { caleaScanerului } = await import('./control-plane.mjs');
  const scanerSrc = fs.readFileSync(caleaScanerului(), 'utf8');
  const re = /add\('([a-z0-9-]+)',\s*'([a-z]+)',\s*[`']([^`']+)[`']/g; const reale = []; let m;
  while ((m = re.exec(scanerSrc))) reale.push({ id: m[1], severity: m[2], title: m[3] });
  cer(`scanerul: id-uri extrase din sursa (control pozitiv al extragerii: >= 10)`, new Set(reale.map((x) => x.id)).size >= 10, String(new Set(reale.map((x) => x.id)).size));
  const ia = (id) => reale.find((x) => x.id === id);
  const scan = { domain: 'client.exemplu.com', findings: ['hndl-exposed', 'tls12-accepted', 'auth-classical'].map(ia).filter(Boolean) };
  cer('scanarea de proba are cele trei constatari reale', scan.findings.length === 3);
  fs.writeFileSync(path.join(T, 'scan.json'), JSON.stringify(scan));
  const r = spawnSync(process.execPath, [path.join(AICI, 'control-plane.mjs'), '--code', T, '--scan', path.join(T, 'scan.json'), '--json'], { encoding: 'utf8' });
  if (r.status !== 0) nemasurat('control-plane.mjs a iesit ' + r.status + ': ' + (r.stderr || '').slice(0, 200));
  plan = JSON.parse(r.stdout);
  cer(`inventarul real a vazut ceva vulnerabil (${plan.inventory.quantumVulnerable} folosiri) si planul are actiuni (${plan.summary.total})`, plan.inventory.quantumVulnerable > 0 && plan.summary.total > 0);
} finally { fs.rmSync(T, { recursive: true, force: true }); }

// ---- raportul
const { report: raport, envelope: plic, evidenceHash } = raportConformitate({ plan, organization: 'Exemplu SRL', date: '2026-09-28' });
const dupa = (f) => raport.findings.find(f);
// 2026-10-18 (libsignal): schimbul de cheie din tests/ e in raport, dar NU expus azi, cu scope test; cel din productie ramane expus
const kexTest = dupa((c) => /tests\//.test(c.ref) && c.nature === 'key-exchange');
const kexProd = dupa((c) => /serviciu\.js/.test(c.ref) && c.nature === 'key-exchange');
cer('schimbul de cheie din cod de test: in raport, scope test, NU expus azi (false, nu null)', kexTest && kexTest.scope === 'test' && kexTest.exposedToday === false);
cer('schimbul de cheie din productie ramane expus azi, scope production', kexProd && kexProd.scope === 'production' && kexProd.exposedToday === true);
cer('rezumatul: inTestCode = 1, iar expusele de azi nu il numara; verdictul spune cate sunt in cod de test', raport.summary.inTestCode === 1 && raport.summary.exposedToday === raport.findings.filter((c) => c.exposedToday === true).length && !raport.findings.some((c) => c.exposedToday === true && c.scope === 'test') && /1 in test code/.test(raport.summary.verdict));
const kex = dupa((c) => c.ref.startsWith('tls-kex:'));
cer('schimbul de cheie clasic (scanare, X25519) e schimb-de-cheie, expus AZI, cu termenele NIST 2027 (curba sub 384 biti) si UE 2030 (risc nedeclarat = inalt)',
  kex && kex.nature === 'key-exchange' && kex.exposedToday && kex.regimes.some((x) => x.regime === 'nist-transitions' && x.parameters === 'curve-below-384' && x.deadline === '2027-12-31')
  && kex.regimes.some((x) => x.regime === 'eu-2025' && x.deadline === '2030-12-31' && /not declared/.test(x.what)));
cer('zilele pana la termen se numara de la data raportului (2026-09-28 -> 2027-12-31 = 459)', kex && kex.regimes[0].days === 459, kex && String(kex.regimes[0].days));
const auth = dupa((c) => c.ref.startsWith('tls-cert:'));
cer('autentificarea clasica e semnatura, BLOCATA de ecosistem, NU expusa azi, dar cu termen', auth && auth.nature === 'signature' && auth.method === 'blocked' && !auth.exposedToday && auth.nearestDeadline === '2027-12-31' && auth.regimes[0].parameters === null && /not visible/.test(auth.regimes[0].what));
const conf = dupa((c) => c.ref.includes(':tls12-accepted'));
cer('TLS 1.2 acceptat e configuratie, fara termen de algoritm', conf && conf.nature === 'configuration' && conf.regimes.length === 0 && conf.nearestDeadline === null);
const inv = raport.findings.filter((c) => c.ref && !c.ref.startsWith('tls-'));
cer(`activele din inventar sunt clasificate (niciunul neclasificat): ${inv.map((c) => c.nature).join(', ')}`, inv.length > 0 && inv.every((c) => c.nature !== 'unclassified'));
const cheie = inv.find((c) => c.nature === 'key-use-unknown');
cer('cheia privata RSA a inventarului: folosire necunoscuta, cu termenele NIST/UE, dar "expusa azi" = NESTIUT (null), nu fals', cheie && cheie.exposedToday === null && cheie.nearestDeadline === (cheie.regimes[0].parameters === 'rsa-or-curve-384' ? '2028-12-31' : '2027-12-31') && ['rsa-or-curve-384', null].includes(cheie.regimes[0].parameters), cheie && String(cheie.current) + ' -> ' + cheie.nearestDeadline);
cer('rezumatul: niciun neclasificat, cel mai apropiat termen 2027-12-31, verdictul numeste expunerea de azi',
  raport.summary.unclassified === 0 && raport.summary.nearestDeadline === '2027-12-31' && /exposed TODAY/.test(raport.summary.verdict));
cer('fara CNSA cerut, regimul CNSA nu apare in raport', !raport.regimes['cnsa-2.0'] && raport.findings.every((c) => c.regimes.every((x) => x.regime !== 'cnsa-2.0')));
cer('fiecare regim din raport isi poarta sursa, data sursei si data citirii', Object.values(raport.regimes).every((g) => g.source && g.sourceDate && g.read));

// ---- plicul AIP-23, prin verificatorul de referinta publicat
const T2 = fs.mkdtempSync(path.join(os.tmpdir(), 'raport-plic-'));
try {
  fs.writeFileSync(path.join(T2, 'plic.json'), JSON.stringify(plic));
  const v = spawnSync(process.execPath, [VERIFY, path.join(T2, 'plic.json'), '--json'], { encoding: 'utf8' });
  let j = null; try { j = JSON.parse(v.stdout); } catch { /* */ }
  cer('plicul compliance trece prin verify-proof.mjs: VALID, integritate PASSED', j && v.status === 0 && j.verdict === 'VALID' && j.levels.some((l) => l.level === 'integrity' && l.state === 'PASSED'), j ? j.verdict : 'fara JSON');
  cer('plicul leaga raportul: evidenceHash = amprenta canonica a raportului', plic.statement.evidenceHash === evidenceHash && evidenceHash === sha256Canonic(raport));
  cer('verificaRaport pe raportul emis: ok', verificaRaport(raport, plic).ok);
  // CONTROL NEGATIV: un raport atins (o zi mai mult pana la un termen) nu mai e cel legat de plic
  const atins = JSON.parse(JSON.stringify(raport)); atins.findings[0].regimes[0] && (atins.findings[0].regimes[0].days += 1);
  cer('CONTROL: raportul atins NU mai trece verificaRaport', !verificaRaport(atins, plic).ok);
  // CONTROL NEGATIV: plicul atins dupa hash pica la verificatorul de referinta
  const pa = JSON.parse(JSON.stringify(plic)); pa.statement.result = 'conform';
  fs.writeFileSync(path.join(T2, 'atins.json'), JSON.stringify(pa));
  const va = spawnSync(process.execPath, [VERIFY, path.join(T2, 'atins.json'), '--json'], { encoding: 'utf8' });
  let ja = null; try { ja = JSON.parse(va.stdout); } catch { /* */ }
  cer('CONTROL: plicul cu rezultatul schimbat dupa hash e INVALID la verificator', ja && va.status === 1 && ja.verdict === 'INVALID', ja ? ja.verdict : 'fara JSON');
} finally { fs.rmSync(T2, { recursive: true, force: true }); }

// ---- riscul si CNSA
const rm = raportConformitate({ plan, organization: 'Exemplu SRL', date: '2026-09-28', risk: 'medium' }).report;
cer('risc mediu: termenul UE devine 2035-12-31', rm.findings.find((c) => c.ref.startsWith('tls-kex:')).regimes.some((x) => x.regime === 'eu-2025' && x.deadline === '2035-12-31'));
const rc = raportConformitate({ plan, organization: 'Exemplu SRL', date: '2026-09-28', cnsa: true }).report;
const kc = rc.findings.find((c) => c.ref.startsWith('tls-kex:')).regimes.find((x) => x.regime === 'cnsa-2.0');
cer('CNSA: TLS-ul scanat e "servere web si servicii cloud", exclusiv 2033, marcat PRESUPUS', kc && kc.category === 'web-cloud' && kc.deadline === '2033-12-31' && kc.assumed === true);
const ic = rc.findings.find((c) => !c.ref.startsWith('tls-') && c.nature !== 'configuration');
const icc = ic && ic.regimes.find((x) => x.regime === 'cnsa-2.0');
cer('CNSA: un activ din inventar fara categorie data NU primeste un termen inventat', icc && icc.deadline === null && /not given/.test(icc.what));
const refInv = ic && ic.ref;
const rcs = raportConformitate({ plan, organization: 'Exemplu SRL', date: '2026-09-28', cnsa: true, cnsaCategories: { [refInv]: 'software-signing' } }).report;
const icx = rcs.findings.find((c) => c.ref === refInv).regimes.find((x) => x.regime === 'cnsa-2.0');
cer('CNSA: categoria data explicit (semnare software) da termenul ei, 2030, nepresupus', icx && icx.deadline === '2030-12-31' && icx.assumed === false);

// ---- CONTROL NEGATIV al metodei: un plan pe un inventar numai PQ nu are nimic de raportat
const curat = raportConformitate({ plan: planeaza({ inventory: [{ ref: 'a', assetType: 'algorithm', name: 'ML-KEM-768', primitive: 'kem', quantumVulnerable: false }] }), organization: 'X', date: '2026-09-28' }).report;
cer('CONTROL: inventar numai PQ -> zero actiuni, fara termen, verdictul o spune', curat.summary.actions === 0 && curat.summary.nearestDeadline === null && /no quantum-vulnerable/.test(curat.summary.verdict));
cer('CONTROL: o actiune cu ref necunoscut NU e ghicita, e numarata neclasificata', natura({ ref: 'altceva:x', source: 'scan' }) === 'unclassified');
let arunca = false; try { raportConformitate({ plan, organization: 'X' }); } catch { arunca = true; }
cer('CONTROL: fara data raportul refuza (e o fotografie datata, nu "azi" implicit)', arunca);
// 2026-09-29, revizuirea adversariala inainte de publicare (RC1-RC3)
const numaiNeclasificat = raportConformitate({ plan: { actions: [{ ref: 'altceva:x', source: 'scan', asset: 'x' }] }, organization: 'X', date: '2026-09-29' }).report;
cer('RC1: numai actiuni neclasificate -> verdictul NU spune "fara algoritmi vulnerabili"', !/no quantum-vulnerable/.test(numaiNeclasificat.summary.verdict) && /UNCLASSIFIED/.test(numaiNeclasificat.summary.verdict), numaiNeclasificat.summary.verdict.slice(0, 80));
const refuza = (o) => { try { raportConformitate(o); return false; } catch (e) { return /real calendar day/.test(e.message); } };
cer('RC2: o data de forma buna dar inexistenta (2026-13-45, 2026-02-30) e refuzata cu motivul ei', refuza({ plan, organization: 'X', date: '2026-13-45' }) && refuza({ plan, organization: 'X', date: '2026-02-30' }));
const refKex = plan.actions.find((a) => String(a.ref).startsWith('tls-kex:'))?.ref;
let rc3; try { rc3 = raportConformitate({ plan, organization: 'X', date: '2026-09-29', cnsa: true, cnsaCategories: { [refKex]: 'constructor' } }).report; } catch (e) { rc3 = e; }
const kc3 = rc3 && rc3.findings ? rc3.findings.find((c) => c.ref === refKex).regimes.find((x) => x.regime === 'cnsa-2.0') : null;
cer('RC3: o categorie CNSA care e un nume mostenit din prototip ("constructor") nu primeste termen si nu arunca', !!kc3 && kc3.deadline === null, rc3 instanceof Error ? rc3.message.slice(0, 60) : kc3 && kc3.what);

// D-828 (2026-12-31): termenul NIST dupa parametri; numele sunt cele scrise de catalogul inventarului (RSA-<biti>, ECDSA-<curba>, Ed25519, X25519, DH-<biti>, DSA)
const CLASE = [['ECDSA-secp256r1', 'curve-below-384'], ['ECDSA-secp256k1', 'curve-below-384'], ['Ed25519', 'curve-below-384'], ['X25519', 'curve-below-384'], ['ECDH-brainpoolP256r1', 'curve-below-384'], ['JWS ES256K (secp256k1)', 'curve-below-384'],
  ['ECDSA-secp384r1', 'rsa-or-curve-384'], ['ECDH-secp521r1', 'rsa-or-curve-384'], ['Ed448', 'rsa-or-curve-384'], ['RSA-2048', 'rsa-or-curve-384'], ['RSA-4096', 'rsa-or-curve-384'],
  ['RSA-1024', 'already-disallowed'], ['ECDSA-secp192r1', 'already-disallowed'], ['DSA', 'already-disallowed'], ['DSA-2048', 'already-disallowed'], ['DH-2048', 'already-disallowed'],
  ['RSA', null], ['ECDSA', null], ['ECDSA/RSA', null], ['RSA-SHA256', null], ['', null]];
const gresite = CLASE.filter(([n_, c]) => clasaParametrilor({ current: n_, problem: n_ ? 'quantum-vulnerable signature (' + n_ + ')' : '' }) !== c).map(([n_]) => n_ || '(gol)');
cer('RC4: ' + CLASE.length + ' nume de algoritmi, fiecare in clasa lui de parametri (sau null cand marimea nu se vede)', gresite.length === 0, gresite.join(', '));
const doua = raportConformitate({ plan: { actions: ['ECDSA-secp384r1', 'ECDSA-secp256r1', 'DSA'].map((x) => ({ ref: 'crypto:algorithm:' + x, source: 'inventory', primitive: 'signature', asset: x, problem: 'quantum-vulnerable signature (' + x + ')', current: x })) }, organization: 'X', date: '2026-12-31' });
cer('RC4: P-384 are termenul 2028, P-256 pe 2027, DSA e deja interzis (zile negative)', doua.report.findings.map((c) => c.regimes[0].deadline).join() === '2028-12-31,2027-12-31,2026-12-30' && doua.report.findings[2].regimes[0].days < 0);
cer('RC5: raportul emis se reface din propriile constatari (parametrii calatoresc in \'current\')', verificaDerivarea(doua.report, doua.envelope).ok === true && verificaDerivarea(raport, plic).ok === true);
const mutat = JSON.parse(JSON.stringify(doua.report)); mutat.findings[1].current = 'ECDSA-secp384r1'; mutat.findings[1].problem = 'quantum-vulnerable signature (ECDSA-secp384r1)';
cer('RC5: CONTROL: o constatare careia i se schimba curba fara termen NU se mai reface', verificaDerivarea(mutat, doua.envelope).ok === false);
cer('D-828: niciun termen din raport nu mai vine din IR 8547 (2030 / 2035 raman numai ale UE)', raport.findings.every((c) => c.regimes.every((x) => x.regime !== 'nist-ir-8547')) && raport.regimes['nist-transitions'].sourceDate === '2026-12-30');

// MAS (Singapore), circulara propusa (2027-01-01): optional, cu felul institutiei spus de ea
const mk = (o) => raportConformitate({ plan, organization: 'Exemplu SRL', date: '2027-01-01', ...o }), tmas = (r) => r.report.findings.find((c) => c.ref.startsWith('tls-kex:')).regimes.find((x) => x.regime === 'mas-proposed');
cer('MAS: fara cerere, regimul nu apare nicaieri', !raport.regimes['mas-proposed'] && !('mas' in raport) && !raport.summary.masPlan && raport.findings.every((c) => c.regimes.every((x) => x.regime !== 'mas-proposed')));
const mf = mk({ mas: 'fi', risk: 'high' }), md = mk({ mas: 'dsib', risk: 'high' }), mc = mk({ mas: 'ciio', risk: 'high' }), mm = mk({ mas: 'fi', risk: 'medium' });
cer('MAS: sistem critic 2030 (fi, dsib) si 2029 (ciio); sistem necritic 2034', [mf, md, mc, mm].map((x) => tmas(x).deadline).join() === '2030-12-31,2030-12-31,2029-12-31,2034-12-31');
cer('MAS: planul pana la 31.12.2027 (364 de zile); depus la MAS pana la 30.06.2027 (180 de zile) pentru dsib si ciio', [mf, md, mc].map((x) => x.report.summary.masPlan.deadline + ':' + x.report.summary.masPlan.days).join() === '2027-12-31:364,2027-06-30:180,2027-06-30:180');
cer('MAS: raportul spune ca e o propunere, in regim si in limite', /^proposed/.test(mf.report.regimes['mas-proposed'].status) && mf.report.limits.some((x) => /still a proposal/.test(x)) && /proposed/.test(tmas(mf).what));
cer('MAS: risc nedeclarat = data sistemelor critice, spus ca atare', tmas(mk({ mas: 'fi' })).deadline === '2030-12-31' && /not declared/.test(tmas(mk({ mas: 'fi' })).what));
cer('MAS: raportul se reface din propriile constatari; felul institutiei schimbat dupa aceea NU', [mf, md, mc, mm].every((x) => verificaDerivarea(x.report, x.envelope).ok === true) && verificaDerivarea({ ...md.report, mas: 'fi' }, md.envelope).ok === false);
let masRau = 0; for (const x of ['bank', 'constructor', '', null, true]) { try { mk({ mas: x }); } catch (e) { if (/mas = fi/.test(e.message)) masRau++; } }
cer('MAS: un fel de institutie necunoscut (si un nume mostenit din prototip) e refuzat cu motivul', masRau === 5, String(masRau));

console.log(`\nraportul de conformitate: ${n - rele}/${n} cum trebuia`);
process.exitCode = rele ? 1 : 0;
