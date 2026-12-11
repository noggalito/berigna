# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 noggalito
"""Run one target of ``targets.py`` under atheris (libFuzzer); see ``scripts/fuzzing.sh``.

    python tests/fuzz/run.py <target> <corpus directory> [libFuzzer options]

An empty corpus directory is filled with the target's seeds first. A finding is an exception
other than BerignaError: libFuzzer stops and writes the input that caused it.
"""

import sys
from pathlib import Path

TESTS = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(TESTS.parent / "src"), str(TESTS)]

import atheris  # noqa: E402

with atheris.instrument_imports(
    include=["berigna", "pyhanko", "pyhanko_certvalidator", "asn1crypto", "signxml"]
):
    from fuzz.targets import TARGETS, check, seeds


def main() -> None:
    if len(sys.argv) < 3 or sys.argv[1] not in TARGETS:
        sys.exit(f"uso: run.py <{'|'.join(TARGETS)}> <corpus> [opciones de libFuzzer]")
    target, corpus = sys.argv[1], Path(sys.argv[2])
    if not any(corpus.iterdir()):
        for number, seed in enumerate(seeds(target)):
            (corpus / f"semilla-{number}").write_bytes(seed)
    atheris.Setup([sys.argv[0], *sys.argv[2:]], lambda data: check(target, data))
    atheris.Fuzz()


if __name__ == "__main__":
    main()
