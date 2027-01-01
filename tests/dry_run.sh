#!/bin/bash
# Прогоняет все стратегии через настоящий парсер zapret2 (Linux-сборка nfqws2 той же версии).
# Использование: tests/dry_run.sh /путь/к/nfqws2 [/путь/к/engine]
set -u
NFQWS=$1; export ENGINE_DIR=$(realpath "${2:-engine}") LISTS_DIR=$(mktemp -d)
chmod 755 "$LISTS_DIR"   # движок в Linux сбрасывает права
bad=0; n=0
while IFS=$'\t' read -r tag id rest; do
  [[ $tag == *CMD ]] || continue
  IFS=$'\t' read -ra all <<<"$rest"; args=()
  for a in "${all[@]}"; do [[ $a == --wf-* ]] || args+=("$a"); done   # ключи WinDivert есть только в Windows
  n=$((n+1))
  if ! out=$("$NFQWS" --qnum=1 --dry-run "${args[@]}" 2>&1); then bad=$((bad+1)); [[ $bad -gt 5 ]] || echo "ОШИБКА $id: $(grep -v "^Loaded\|^Running" <<<"$out" | tail -2)"; fi
done < <(cargo test -q -p zcore -- --ignored --nocapture dump_all_command_lines 2>/dev/null)
echo "проверено: $n, ошибок: $bad"; [[ $bad == 0 && $n -gt 0 ]]
