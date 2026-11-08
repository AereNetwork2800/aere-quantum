#!/bin/bash
# control-negativ-martor-agenti-curatenie-dovada.sh (2026-11-06): dovada ca controlul negativ al martorului nu lasa nimic in Temp-ul masinii
# cand ceasul lui TAIE rularile probei (forma veche lasa cate un dosar aere-martor-agenti-* pe fiecare rulare taiata: 408 pe 6 nov, ~15 GB).
# Ruleaza controlul de doua ori cu ceasul de 1,5 s (toate rularile probei taiate, deci iesirea e 2 NEMASURAT pe amandoua): o data forma din
# HEAD (sau AERE_FORMA_VECHE=<commit>, implicit forma de dinainte de reparatie), o data forma din dosarul de lucru, si numara dosarele
# aere-martor-agenti-* si aere-martor-ctl-* aparute in Temp. Cere: forma veche lasa > 0 (controlul pozitiv al numaratorii), forma noua 0.
# Dosarele lasate de forma veche se sterg la capat (numai cele aparute in rulare). Iese 0 VERDE, 1 ROSU, 2 STRICAT.
# AERE-DOVADA-FARA-FLOTA: ruleaza numai node pe laptop, fara ssh/docker
set -u
A="$(cd "$(dirname "$0")" && pwd)"
R="$(git -C "$A" rev-parse --show-toplevel)" || exit 2
TMPW="$(node -e 'process.stdout.write(require("os").tmpdir())')"
VECHE="${AERE_FORMA_VECHE:-972ee0e08}"
lista() { node -e 'const fs=require("fs"),p=require("path");const d=process.argv[1];for(const n of fs.readdirSync(d))if(/^aere-martor-(agenti|ctl)-/.test(n))console.log(p.join(d,n))' "$TMPW"; }
V="$A/._cnma-veche-$$.mjs"
git -C "$R" show "$VECHE:tools/agent-policy/control-negativ-martor-agenti.mjs" > "$V" || { echo "STRICAT: forma veche $VECHE nu se poate citi"; exit 2; }
grep -q 'stergeCopia' "$V" && { echo "STRICAT: forma veche $VECHE are deja reparatia"; rm -f "$V"; exit 2; }
grep -q 'stergeCopia' "$A/control-negativ-martor-agenti.mjs" || { echo "STRICAT: forma de lucru nu are reparatia"; rm -f "$V"; exit 2; }
O=$(mktemp -d); trap 'rm -f "$V"; rm -rf "$O"' EXIT
lista | sort > "$O/0"
AERE_CONTROL_CEAS_MS=1500 AERE_CONTROL_PARALEL=4 node "$V" < /dev/null > "$O/veche.out" 2>&1
cv=$?
sleep 5; lista | sort > "$O/1"
AERE_CONTROL_CEAS_MS=1500 AERE_CONTROL_PARALEL=4 node "$A/control-negativ-martor-agenti.mjs" < /dev/null > "$O/noua.out" 2>&1
cn=$?
sleep 5; lista | sort > "$O/2"
lv=$(comm -13 "$O/0" "$O/1" | wc -l); ln=$(comm -13 "$O/1" "$O/2" | wc -l)
tv=$(grep -c 'NEMASURAT' "$O/veche.out"); tn=$(grep -c 'NEMASURAT' "$O/noua.out")
echo "forma veche ($VECHE): cod $cv, randuri NEMASURAT $tv, dosare lasate in Temp $lv"
echo "forma noua (lucru):   cod $cn, randuri NEMASURAT $tn, dosare lasate in Temp $ln, avertismente: $(grep -c AVERTISMENT "$O/noua.out")"
# curatenia: numai ce a aparut in cele doua rulari
comm -13 "$O/0" "$O/2" > "$O/de-sters"; while read -r d; do rm -rf "$d" < /dev/null; done < "$O/de-sters"
[ "$cv" = 2 ] && [ "$cn" = 2 ] && [ "$tv" -gt 0 ] && [ "$tn" -gt 0 ] || { echo "STRICAT: rularile nu au fost taiate de ceas cum cere dovada (coduri $cv/$cn)"; exit 2; }
[ "$lv" -gt 0 ] || { echo "STRICAT: forma veche nu a lasat nimic, deci numaratoarea nu poate deosebi formele"; exit 2; }
[ "$ln" = 0 ] && { echo "REZULTAT: VERDE (forma veche lasa $lv, forma noua 0)"; exit 0; }
echo "REZULTAT: ROSU (forma noua a lasat $ln)"; exit 1
