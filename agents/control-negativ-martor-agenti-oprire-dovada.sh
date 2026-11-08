#!/bin/bash
# control-negativ-martor-agenti-oprire-dovada.sh (2026-11-08): dovada OPRIRII LA RANDUL-TINTA din control-negativ-martor-agenti.mjs.
# De ce: controlul ruleaza proba martorului (158 de randuri) o data pe plantare (131 + 3 neutre); in trecerea completa din 8 nov a tinut 2889 s
# din bugetul noptii si a iesit taiat. Forma noua opreste proba unei plantari in clipa in care randul ei a picat. Trei cazuri, pe doua
# plantari reale (una cu randul devreme, una tarziu in proba), fiecare cu codul de iesire SI randurile numarate:
#   A forma noua                     cod 0, 2 x "ROSU cum trebuia ... proba oprita dupa el", "oprite la randul-tinta: 2 din 2"
#   B tinta falsa (control negativ)  cod 1, 2 x "CONTROL CAZUT": fara randul cerut oprirea nu are loc si plantarea cade, ca inainte
#   C forma veche (rulare intreaga)  cod 0, 2 x "ROSU cum trebuia" FARA "oprita", "oprite la randul-tinta: 0 din 2"
# Iesire: 0 toate trei cum trebuia, 1 cel putin unul altfel, 2 NEMASURAT (martorul nu e verde in acest mediu: la un strain fara
# AERE_VERIFY_PROOF, ca la controlul insusi). Durata lui A si C se tipareste (economia pe aceste doua plantari).
# AERE-DOVADA-FARA-FLOTA: ruleaza numai proba martorului pe copii locale (notarul-mock), fara ssh, docker sau systemctl.
set -u
AICI="$(cd "$(dirname "$0")" && pwd)"
C="$AICI/control-negativ-martor-agenti.mjs"
P='plicul neobiect nejudecat (forma)|integritatea paginii de capete nejudecata'
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
bine=0; rau=0
# caz nume cod-asteptat [VAR=val...]: ruleaza controlul partial cu mediul dat, iesirea in $W/<nume>
caz() {
  local n=$1 a=$2; shift 2
  local t0; t0=$(date +%s)
  env AERE_CONTROL_DOAR="$P" "$@" node "$C" < /dev/null > "$W/$n" 2>&1
  local c=$?
  echo "$n: cod $c (asteptat $a), $(( $(date +%s) - t0 )) s"
  # fara martorul verde nicio plantare nu masoara nimic (si B ar trece pe un mediu stricat): NEMASURAT pe nume, nu RAU
  grep -q '^  OK       martorul: copia neatinsa verde' "$W/$n" || { echo "NEMASURAT: in cazul $n martorul nu e verde in acest mediu: $(grep -m1 'martorul' "$W/$n" | cut -c1-220)"; echo "  (la un strain: AERE_VERIFY_PROOF=<verify-proof.mjs de pe aere.network/tools>, ca la controlul insusi)"; exit 2; }
  [ "$c" = "$a" ] || { echo "  RAU  $n: codul"; rau=$((rau+1)); return 1; }
  return 0
}
numara() { grep -c -- "$2" "$W/$1"; }
verifica() {
  local n=$1 ce=$2 tipar=$3 cer=$4; local x; x=$(numara "$n" "$tipar")
  if [ "$x" = "$cer" ]; then echo "  BINE $n: $ce ($x)"; bine=$((bine+1)); else echo "  RAU  $n: $ce: $x, cerut $cer"; rau=$((rau+1)); fi
}
if caz A 0; then
  verifica A "rosii oprite la randul lor" 'ROSU cum trebuia .*proba oprita dupa el' 2
  verifica A "numaratoarea opririlor" 'oprite la randul-tinta: 2 din 2' 1
fi
if caz B 1 AERE_CONTROL_TINTA_FALSA=1; then
  verifica B "plantari cazute fara randul cerut" 'CONTROL CAZUT' 2
  verifica B "nicio oprire" 'oprite la randul-tinta: 0 din 2' 1
fi
if caz C 0 AERE_CONTROL_RULARE_INTREAGA=1; then
  verifica C "rosii pe rularea intreaga" 'ROSU cum trebuia' 2
  verifica C "nicio oprire" 'proba oprita dupa el' 0
fi
for n in A B C; do [ -f "$W/$n" ] && { echo "--- $n (ultimele randuri)"; tail -5 "$W/$n" | cut -c1-200; }; done
echo "== BINE $bine, RAU $rau"
[ "$rau" = 0 ] && [ "$bine" = 6 ] && exit 0
exit 1
