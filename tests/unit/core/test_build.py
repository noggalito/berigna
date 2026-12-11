# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 noggalito
"""Whether the build is official (AM-18)."""

import sys
import types

import pytest

from berigna.core.build import Build, build


@pytest.mark.parametrize(
    ("official", "expected"), [(True, Build.OFFICIAL), (False, Build.UNOFFICIAL)]
)
def test_the_module_written_by_meson_says_it(
    monkeypatch: pytest.MonkeyPatch, official: bool, expected: Build
) -> None:
    module = types.ModuleType("berigna._build")
    module.OFFICIAL = official  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "berigna._build", module)
    assert build() is expected


def test_never_official_in_the_tests() -> None:
    """From the source tree there is no module; the CI's packages are built without
    -Doficial=true (only scripts/version.py etiquetar sets it)."""
    assert build() in (Build.SOURCE, Build.UNOFFICIAL)
