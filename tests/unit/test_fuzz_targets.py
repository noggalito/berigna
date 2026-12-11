# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 noggalito
"""The fuzzing targets (AM-14, AM-15) on their seeds and on a few cuts of them, without
atheris: so that every CI run checks they still work, and replays what the fuzzer found."""

from pathlib import Path

import pytest

from fuzz.targets import TARGETS, check, seeds


@pytest.mark.parametrize("target", TARGETS)
def test_targets_take_their_seeds_and_cuts_of_them(target: str) -> None:
    for seed in seeds(target):
        for data in (seed, seed[: len(seed) // 2], seed[:-1], b"", seed[:16]):
            check(target, data)


FOUND = sorted((Path(__file__).resolve().parents[1] / "data" / "fuzz").glob("*/*"))


@pytest.mark.parametrize("found", FOUND, ids=lambda path: f"{path.parent.name}/{path.name}")
def test_what_the_fuzzer_found_stays_fixed(found: Path) -> None:
    """Each input in tests/data/fuzz/<target>/ once raised something other than
    BerignaError (the fix is named in the file's commit)."""
    check(found.parent.name, found.read_bytes())
