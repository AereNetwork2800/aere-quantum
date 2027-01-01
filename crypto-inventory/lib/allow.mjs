// The written reasons: a list of the findings that --fail-on may accept, each with its reason. One per line:
//   <file> | <algorithm> | <why it stays>
// <file> is the path as the scan prints it, or a folder written as folder/**; <algorithm> is the name as the scan prints it, or *.
// An entry that matches nothing any more fails too: otherwise the list becomes an open door for whatever appears there later.
export const NO_REASON = 'to do: say why this stays';

export function parseAllow(text, name = 'allow list') {
  const entries = [], errors = [];
  text.replace(/^\uFEFF/, '').split(/\r?\n/).forEach((raw, i) => {
    const line = raw.trim(); if (!line || line.startsWith('#')) return;
    const [file, algorithm, ...rest] = line.split('|').map((x) => x.trim()), reason = rest.join(' | ');
    if (!file || !algorithm || !reason) { errors.push(`${name}:${i + 1}: expected "<file> | <algorithm> | <why it stays>"`); return; }
    if (file.includes('*') && !/^([^*]+\/)?\*\*$/.test(file)) { errors.push(`${name}:${i + 1}: a pattern is only accepted as folder/**`); return; }
    if (file === '**' && algorithm === '*') { errors.push(`${name}:${i + 1}: this entry would accept everything`); return; }
    entries.push({ file, algorithm, reason, line: i + 1, used: 0 });
  });
  if (errors.length) throw new Error(errors.join('; '));
  return entries;
}

const fits = (e, f) => (e.algorithm === '*' || e.algorithm === f.name) && (e.file === f.file || (e.file.endsWith('**') && f.file.startsWith(e.file.slice(0, -2))));

// counted: does --fail-on count this finding? The findings left over, and the entries that matched nothing it counts
export function applyAllow(findings, entries, counted) {
  const left = findings.filter((f) => { if (!counted(f)) return true; let ok = false; for (const e of entries) if (fits(e, f)) { e.used++; ok = true; } return !ok; });
  return { left, accepted: findings.length - left.length, stale: entries.filter((e) => !e.used), noReason: entries.filter((e) => e.reason === NO_REASON) };
}

// the first list, written from what is there today: one line per file and algorithm, each waiting for its reason
export function startAllow(findings, counted) {
  const lines = [...new Set(findings.filter(counted).map((f) => `${f.file} | ${f.name} | ${NO_REASON}`))].sort();
  return ['# Cryptography accepted in this code, each line with its reason. Read by: inventar.mjs scan <dir> --fail-on <list> --allow <this file>', '# <file> | <algorithm> | <why it stays>', ...lines, ''].join('\n');
}
