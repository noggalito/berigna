# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 noggalito
"""Whether this copy of berigna is an official build of noggalito (AM-18, CS-17).

The official packages come from the release process (``scripts/version.py etiquetar``), which
configures meson with ``-Doficial=true``; meson then installs ``berigna/_build.py``. Any other
package says it is not official, and a run from the source tree has no such module.

It is an indication, not a proof: whoever modifies berigna can change it too. The proof is the
signed package repository and the SHA-256 published on the website.
"""

import enum
import importlib


class Build(enum.Enum):
    OFFICIAL = "official"
    UNOFFICIAL = "unofficial"
    SOURCE = "source"


def build() -> Build:
    try:
        module = importlib.import_module("berigna._build")
    except ImportError:
        return Build.SOURCE
    return Build.OFFICIAL if getattr(module, "OFFICIAL", False) is True else Build.UNOFFICIAL
