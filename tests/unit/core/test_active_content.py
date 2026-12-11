# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 noggalito
"""Active content of a PDF, warned about before signing (AM-03, CS-03)."""

import io
from pathlib import Path

import pytest
from pyhanko.pdf_utils.reader import PdfFileReader

from berigna.core.active_content import ActiveContent, find_active_content
from berigna.core.documents import inspect_document
from support.pdfs import pdf_with, two_page_pdf
from support.pki import minimal_pdf

A = ActiveContent


def _found(pdf: bytes) -> tuple[ActiveContent, ...]:
    return find_active_content(PdfFileReader(io.BytesIO(pdf), strict=False))


def test_plain_pdfs_have_none() -> None:
    assert _found(minimal_pdf()) == ()
    assert _found(two_page_pdf()) == ()


@pytest.mark.parametrize(
    ("catalog", "page", "extra", "expected"),
    [
        # document-level JavaScript (name tree), run by the viewer when it opens the file
        (
            b"/Names << /JavaScript 4 0 R >>",
            b"",
            (b"<< /Names [(a) 5 0 R] >>", b"<< /S /JavaScript /JS (app.alert(1)) >>"),
            (A.JAVASCRIPT,),
        ),
        # JavaScript on opening: both automatic and JavaScript
        (b"/OpenAction << /S /JavaScript /JS (x) >>", b"", (), (A.JAVASCRIPT, A.AUTOMATIC_ACTIONS)),
        # JavaScript chained after a harmless GoTo
        (
            b"/OpenAction << /S /GoTo /D [3 0 R /Fit] /Next << /S /JavaScript /JS (x) >> >>",
            b"",
            (),
            (A.JAVASCRIPT, A.AUTOMATIC_ACTIONS),
        ),
        # opening on a page is navigation, not an action
        (b"/OpenAction [3 0 R /Fit]", b"", (), ()),
        (b"/OpenAction << /S /GoTo /D [3 0 R /Fit] >>", b"", (), ()),
        # launching a program or a web page on opening
        (b"/OpenAction << /S /Launch /F (calc.exe) >>", b"", (), (A.AUTOMATIC_ACTIONS,)),
        (b"/OpenAction << /S /URI /URI (https://example.org) >>", b"", (), (A.AUTOMATIC_ACTIONS,)),
        # actions of the document (on closing, printing…) and of a page
        (
            b"/AA << /WP << /S /JavaScript /JS (x) >> >>",
            b"",
            (),
            (A.JAVASCRIPT, A.AUTOMATIC_ACTIONS),
        ),
        (b"", b"/AA << /O << /S /URI /URI (https://example.org) >> >>", (), (A.AUTOMATIC_ACTIONS,)),
        # optional content, attachments and XFA
        (b"/OCProperties << /OCGs [] /D << >> >>", b"", (), (A.OPTIONAL_CONTENT,)),
        (
            b"/Names << /EmbeddedFiles << /Names [(a.exe) 4 0 R] >> >>",
            b"",
            (b"<< /Type /Filespec /F (a.exe) >>",),
            (A.ATTACHMENTS,),
        ),
        (
            b"",
            b"/Annots [4 0 R]",
            (
                b"<< /Type /Annot /Subtype /FileAttachment "
                b"/Rect [0 0 10 10] /FS << /F (a.txt) >> >>",
            ),
            (A.ATTACHMENTS,),
        ),
        (b"/AcroForm << /Fields [] /XFA (x) >>", b"", (), (A.XFA,)),
        # JavaScript behind a link (needs a click: JavaScript, not automatic) and in a field
        (
            b"",
            b"/Annots [4 0 R]",
            (
                b"<< /Type /Annot /Subtype /Link /Rect [0 0 10 10] "
                b"/A << /S /JavaScript /JS (x) >> >>",
            ),
            (A.JAVASCRIPT,),
        ),
        (
            b"/AcroForm << /Fields [4 0 R] >>",
            b"",
            (b"<< /FT /Tx /T (a) /AA << /K << /S /JavaScript /JS (x) >> >> >>",),
            (A.JAVASCRIPT,),
        ),
        # a link to a web page is not active content
        (
            b"",
            b"/Annots [4 0 R]",
            (
                b"<< /Type /Annot /Subtype /Link /Rect [0 0 10 10] "
                b"/A << /S /URI /URI (https://example.org) >> >>",
            ),
            (),
        ),
    ],
)
def test_found(
    catalog: bytes, page: bytes, extra: tuple[bytes, ...], expected: tuple[ActiveContent, ...]
) -> None:
    assert _found(pdf_with(catalog, page, extra)) == expected


def test_all_of_them_in_the_order_of_the_enum() -> None:
    pdf = pdf_with(
        b"/AcroForm << /Fields [] /XFA (x) >> /OCProperties << /OCGs [] /D << >> >> "
        b"/OpenAction << /S /JavaScript /JS (x) >> "
        b"/Names << /EmbeddedFiles << /Names [(a) 4 0 R] >> >>",
        extra=(b"<< /Type /Filespec /F (a) >>",),
    )
    assert _found(pdf) == tuple(ActiveContent)


def test_cycles_and_damage_do_not_hang_or_raise() -> None:
    # a page tree whose node is its own kid, and an action chained to itself
    cyclic = pdf_with(b"/OpenAction 4 0 R", extra=(b"<< /S /GoTo /D [3 0 R /Fit] /Next 4 0 R >>",))
    assert _found(cyclic) == (A.AUTOMATIC_ACTIONS,)
    looped = pdf_with(b"", b"/Kids [3 0 R]")
    assert _found(looped) == ()
    broken = pdf_with(b"/Names 9 0 R")  # a reference to an object that does not exist
    assert _found(broken) == ()


def test_inspect_document_reports_it(tmp_path: Path) -> None:
    path = tmp_path / "activo.pdf"
    path.write_bytes(pdf_with(b"/OpenAction << /S /JavaScript /JS (x) >>"))
    assert inspect_document(path).active == (A.JAVASCRIPT, A.AUTOMATIC_ACTIONS)
    plain = tmp_path / "simple.pdf"
    plain.write_bytes(minimal_pdf())
    assert inspect_document(plain).active == ()
