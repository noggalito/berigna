# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 noggalito
"""Fuzzing targets of BRG-SEG-001 (AM-14, AM-15): what berigna reads from files that anyone
can hand to it, and the seeds each one starts from.

Each target takes arbitrary bytes and either returns or raises a
:class:`~berigna.core.errors.BerignaError`, which the interface explains. Any other exception
is a finding: it would reach the user as an unexpected error (ERR-000), or worse. Verification
runs offline, at a fixed moment, with the test PKI as the trust store.

``tests/fuzz/run.py`` drives them with atheris (``scripts/fuzzing.sh``);
``tests/unit/test_fuzz_targets.py`` runs them on their seeds in every CI run.
"""

import datetime as dt
import tempfile
from collections.abc import Callable
from contextlib import suppress
from functools import cache
from pathlib import Path

from pyhanko.sign.fields import MDPPerm

from berigna.core.documents import detect_kind, inspect_document, text_preview
from berigna.core.errors import BerignaError
from berigna.core.formats.cades import CadesPackaging
from berigna.core.formats.xades import XadesPackaging
from berigna.core.trust.tsl import load_tsl
from berigna.core.validation import verify_cades, verify_pdf, verify_xades
from support.certified import certified_pdf
from support.pdfs import pdf_with, two_page_pdf
from support.pki import NOW, Pki, build_pki, minimal_pdf
from support.signatures import cades, xades
from support.signed import sign, signed_with_revinfo

DATA = Path(__file__).resolve().parents[1] / "data"
TSL = DATA / "tsl" / "tsl-pe-2026-08-10.xml"
TSL_CRL = DATA / "tsl" / "indecopi-tsl-2026-10-27.crl"
TSL_MOMENT = dt.datetime(2026, 10, 28, 12, tzinfo=dt.UTC)  # inside the CRL's validity
CONTENT = b"<acta><numero>1</numero></acta>"  # what the CAdES and XAdES seeds sign


@cache
def _pki() -> Pki:
    return build_pki()


@cache
def _scratch() -> Path:
    return Path(tempfile.mkdtemp(prefix="berigna-fuzz-")) / "documento"


def _documents(data: bytes) -> None:
    """``core.documents``: what opening a file does before anything is shown."""
    detect_kind(data)
    text_preview(data)
    path = _scratch()
    path.write_bytes(data)
    inspect_document(path)  # PDF structure, permissions and active content (AM-03)


def _pdf(data: bytes) -> None:
    verify_pdf(data, _pki().store, moment=NOW, online=False)


def _cades(data: bytes) -> None:
    with suppress(BerignaError):  # as a .p7m, then as the .p7s of CONTENT
        verify_cades(data, _pki().store, moment=NOW, online=False)
    verify_cades(data, _pki().store, content=CONTENT, moment=NOW, online=False)


def _xades(data: bytes) -> None:
    verify_xades(data, _pki().store, content=CONTENT, moment=NOW, online=False)


def _tsl(data: bytes) -> None:
    load_tsl(data, moment=TSL_MOMENT, signer_crl=TSL_CRL.read_bytes())


TARGETS: dict[str, Callable[[bytes], None]] = {
    "documentos": _documents,
    "pdf": _pdf,
    "cades": _cades,
    "xades": _xades,
    "tsl": _tsl,
}


def check(target: str, data: bytes) -> None:
    """Run ``target`` on ``data``; only a :class:`BerignaError` is an expected failure."""
    with suppress(BerignaError):
        TARGETS[target](data)


def _pdfs() -> list[bytes]:
    pki = _pki()
    signed, _leaf = sign(pki, minimal_pdf())
    return [
        minimal_pdf(),
        two_page_pdf(),
        signed,
        signed_with_revinfo(pki),
        certified_pdf(pki, MDPPerm.FILL_FORMS),
        pdf_with(b"/OpenAction << /S /JavaScript /JS (x) >>"),
    ]


def _cades_seeds() -> list[bytes]:
    return [cades(_pki(), CONTENT, packaging)[0] for packaging in CadesPackaging]


def _xades_seeds() -> list[bytes]:
    return [xades(_pki(), CONTENT, packaging)[0] for packaging in XadesPackaging]


_SEEDS: dict[str, Callable[[], list[bytes]]] = {
    "documentos": lambda: [*_pdfs(), CONTENT, *_cades_seeds()[:1], b"nombre;monto\nRosa;100\n"],
    "pdf": _pdfs,
    "cades": _cades_seeds,
    "xades": _xades_seeds,
    "tsl": lambda: [TSL.read_bytes()],
}


def seeds(target: str) -> list[bytes]:
    """Valid inputs to mutate from: the fuzzer reaches deeper starting from real structures."""
    return _SEEDS[target]()
