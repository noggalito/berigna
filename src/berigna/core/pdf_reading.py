# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 noggalito
"""pyHanko's PDF reader with a budget of reads, for a PDF from outside (AM-14).

pyHanko 0.25 loops forever on some damaged cross-reference tables: it reads the same byte
again and again without moving on (found by fuzzing on 2026-12-10; 0.38 refuses that file).
Every PDF that berigna opens, verifies or checks for active content is read through
:func:`pdf_reader`, whose stream fails once it has been read more times than any real
document needs. The failure is a ``PdfReadError``, so each caller treats it as the damaged
PDF it is.

A valid PDF takes about one read per byte or fewer, from opening it to verifying all of its
signatures (measured on the test documents); the budget allows 64 per byte, plus a fixed
margin, with a ceiling so that a large file cannot buy a loop of hours.
"""

import io

from pyhanko.pdf_utils.misc import PdfReadError
from pyhanko.pdf_utils.reader import PdfFileReader

READS_PER_BYTE = 64
READS_MARGIN = 1_000_000
READS_CEILING = 100_000_000


class _BoundedStream(io.BytesIO):
    def __init__(self, data: bytes) -> None:
        super().__init__(data)
        self._left = READS_MARGIN + min(READS_PER_BYTE * len(data), READS_CEILING)

    def _spend(self) -> None:
        self._left -= 1
        if self._left < 0:
            raise PdfReadError("the PDF structure is read in a loop: damaged PDF")

    def read(self, size: int | None = -1, /) -> bytes:
        self._spend()
        return super().read(size)

    def readline(self, size: int | None = -1, /) -> bytes:
        self._spend()
        return super().readline(size)


def pdf_reader(data: bytes) -> PdfFileReader:
    """``PdfFileReader(data, strict=False)``, with the budget of reads."""
    return PdfFileReader(_BoundedStream(data), strict=False)
