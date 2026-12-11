# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 noggalito
"""The budget of reads of pyHanko's PDF reader (AM-14)."""

from pathlib import Path

import pytest
from pyhanko.pdf_utils.misc import PdfReadError

from berigna.core import pdf_reading
from berigna.core.pdf_reading import pdf_reader
from support.pki import minimal_pdf

LOOP = Path(__file__).resolve().parents[2] / "data" / "fuzz" / "pdf" / "xref-en-bucle.pdf"


def test_a_valid_pdf_is_read() -> None:
    assert int(pdf_reader(minimal_pdf()).root["/Pages"]["/Count"]) == 1


def test_a_reader_in_a_loop_is_stopped() -> None:
    """pyHanko 0.25 reads this damaged cross-reference table forever (found by fuzzing)."""
    with pytest.raises(PdfReadError):
        pdf_reader(LOOP.read_bytes())


def test_the_budget_grows_with_the_file_up_to_a_ceiling(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pdf_reading, "READS_MARGIN", 0)
    assert pdf_reader(minimal_pdf()).root["/Pages"]  # 64 reads per byte are plenty
    monkeypatch.setattr(pdf_reading, "READS_CEILING", 10)
    with pytest.raises(PdfReadError):
        pdf_reader(minimal_pdf())
