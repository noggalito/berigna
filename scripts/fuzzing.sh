#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 noggalito
# Fuzzing with atheris of what berigna reads from files (AM-14, AM-15 of BRG-SEG-001):
#
#   scripts/fuzzing.sh <documentos|pdf|cades|xades|tsl|tarjeta> [segundos]   (600 by default)
#   scripts/fuzzing.sh horas                                         (time accumulated)
#
# atheris is not packaged in Debian: it is installed apart, in build/fuzz/lib, for the
# Python of .venv. The corpus grows in build/fuzz/<target>/corpus; an input that raises
# something other than BerignaError is left in build/fuzz/<target>/hallazgos. Each run adds
# a line to build/fuzz/registro.tsv (date, target, seconds, result).
set -eu
cd "$(git rev-parse --show-toplevel)"
PY=${PYTHON:-.venv/bin}/python
ATHERIS=3.1.0
REGISTRO=build/fuzz/registro.tsv

if [ "${1:-}" = horas ]; then
    [ -f "$REGISTRO" ] || { echo "sin ejecuciones"; exit 0; }
    awk -F '\t' '{ s[$2] += $3; t += $3 }
        END { for (k in s) printf "%s: %.1f h\n", k, s[k] / 3600; printf "total: %.1f h\n", t / 3600 }' \
        "$REGISTRO"
    exit 0
fi

objetivo=${1:?"uso: $0 <documentos|pdf|cades|xades|tsl|tarjeta> [segundos] | horas"}
segundos=${2:-600}
if [ ! -d build/fuzz/lib/atheris ]; then
    uv pip install --quiet --python "$PY" --target build/fuzz/lib "atheris==$ATHERIS"
fi
dir=build/fuzz/$objetivo
mkdir -p "$dir/corpus" "$dir/hallazgos"
inicio=$(date +%s)
resultado=limpio
PYTHONPATH=build/fuzz/lib "$PY" tests/fuzz/run.py "$objetivo" "$dir/corpus" \
    -max_total_time="$segundos" -timeout=30 -rss_limit_mb=4096 \
    -artifact_prefix="$dir/hallazgos/" || resultado=hallazgo
printf '%s\t%s\t%s\t%s\n' "$(date -Iseconds)" "$objetivo" "$(($(date +%s) - inicio))" \
    "$resultado" >> "$REGISTRO"
echo "$objetivo: $resultado; hallazgos en $dir/hallazgos"
[ "$resultado" = limpio ]
