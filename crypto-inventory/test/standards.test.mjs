// The post-quantum token algorithms of RFC 9964 are recognized where the classical ones are, and the advice names the published standards.
import test from 'node:test'; import assert from 'node:assert/strict'; import fs from 'node:fs'; import os from 'node:os'; import path from 'node:path';
import { scaneaza as scan } from '../lib/scan.mjs'; import { REC } from '../lib/catalog.mjs';
const inFolder = (files, f) => { const d = fs.mkdtempSync(path.join(os.tmpdir(), 'inventory-')); try { for (const [n, t] of Object.entries(files)) fs.writeFileSync(path.join(d, n), t); return f(scan(d).findings); } finally { fs.rmSync(d, { recursive: true, force: true }); } };
const of = (list, file) => list.filter((x) => x.file === file).map((x) => [x.name, x.classification, x.quantumVulnerable, x.line]);

test('JavaScript: a token signed with ML-DSA-65 is fine, the one signed with ES256 beside it is not', () => inFolder({
  'sign.mjs': "import { SignJWT } from 'jose';\nexport const a = (k) => new SignJWT({}).setProtectedHeader({ alg: 'ML-DSA-65' }).sign(k);\nexport const b = (k) => new SignJWT({}).setProtectedHeader({ alg: 'ES256' }).sign(k);\n",
}, (l) => assert.deepEqual(of(l, 'sign.mjs'), [['ML-DSA-65', 'quantum-safe', false, 2], ['JWS ES256', 'quantum-vulnerable', true, 3]])));

test('Python: the accepted algorithms are read one by one', () => inFolder({
  'check.py': "from jwcrypto import jwt\nALLOWED = ['ML-DSA-44', 'ML-DSA-87', 'RS256']\n",
}, (l) => assert.deepEqual(of(l, 'check.py').map((x) => x.slice(0, 3)), [['ML-DSA-44', 'quantum-safe', false], ['ML-DSA-87', 'quantum-safe', false], ['JWS RS256', 'quantum-vulnerable', true]])));

test('the same words without a token library are not a finding of the token rule', () => inFolder({
  'names.mjs': "export const label = 'ML-DSA-65';\n",
}, (l) => assert.equal(l.filter((x) => x.api === 'JWT algorithm').length, 0)));

test('the advice names the published standards and no longer calls them drafts', () => {
  assert.match(REC.JWT, /RFC 9964/); assert.match(REC.SIG, /RFC 10073/); assert.match(REC.KEX, /RFC 10024/);
  for (const [k, v] of Object.entries(REC)) assert.doesNotMatch(v, /IETF draft|no final standard/, k);
});
