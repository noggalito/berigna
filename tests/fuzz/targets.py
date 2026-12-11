# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 noggalito
"""Fuzzing targets of BRG-SEG-001 (AM-14, AM-15, AM-19): what berigna reads from files that
anyone can hand to it and what it reads from the card, and the seeds each one starts from.

Each target takes arbitrary bytes and either returns or raises a
:class:`~berigna.core.errors.BerignaError`, which the interface explains. Any other exception
is a finding: it would reach the user as an unexpected error (ERR-000), or worse. Verification
runs offline, at a fixed moment, with the test PKI as the trust store.

``tests/fuzz/run.py`` drives them with atheris (``scripts/fuzzing.sh``);
``tests/unit/test_fuzz_targets.py`` runs them on their seeds in every CI run.
"""

import datetime as dt
import hashlib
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
from berigna.core.token.dnie_v2 import (
    DNIE_V2_ATR,
    INS_VERIFY,
    CertificateSlot,
    DnieV2Token,
)
from berigna.core.token.pin import Pin
from berigna.core.trust.tsl import load_tsl
from berigna.core.validation import verify_cades, verify_pdf, verify_xades
from support.cards import make_card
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


class _ScriptedCard:
    """A card whose answers are the fuzzer's bytes: for each APDU, two bytes of status word,
    two of length and that many bytes of data; once they run out, 6A82 (file not found).

    It also checks what the driver sends (AM-19): only commands of its allow-list reach the
    card (the driver refuses the rest before sending them, so an attempt is a finding, not an
    expected error), and VERIFY at most once per session, since a repeated VERIFY with a
    wrong PIN spends the tries."""

    atr = DNIE_V2_ATR

    def __init__(self, script: bytes) -> None:
        self._script = script
        self._at = 0
        self.verifies = 0

    def transmit(self, apdu: bytes | bytearray) -> tuple[bytes, int]:
        if apdu[1] == INS_VERIFY and len(apdu) > 4:  # not the query of the tries left (#114)
            self.verifies += 1
            if self.verifies > 1:
                raise AssertionError("VERIFY sent twice in one session")
        if self._at + 4 > len(self._script):
            return b"", 0x6A82
        status = int.from_bytes(self._script[self._at : self._at + 2], "big")
        length = int.from_bytes(self._script[self._at + 2 : self._at + 4], "big")
        data = self._script[self._at + 4 : self._at + 4 + length]
        self._at += 4 + length
        return data, status

    def close(self) -> None:
        pass


def _card(data: bytes) -> None:
    """``core.token.dnie_v2`` against a card that answers anything: what a damaged, foreign
    or hostile card can make the driver do, from reading the certificate to signing."""
    with DnieV2Token(_ScriptedCard(data), sleep=lambda _seconds: None) as token:
        with suppress(BerignaError):
            token.read_certificate(CertificateSlot.AUTHENTICATION)
        with suppress(BerignaError):
            token.signing_certificate()
        with suppress(BerignaError):
            token.pin_tries_left()
        with suppress(BerignaError):
            token.verify_pin(Pin("123456"))
        token.sign_digest(hashlib.sha256(b"berigna").digest())


TARGETS: dict[str, Callable[[bytes], None]] = {
    "documentos": _documents,
    "pdf": _pdf,
    "cades": _cades,
    "xades": _xades,
    "tsl": _tsl,
    "tarjeta": _card,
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


class _Recorder:
    """The simulator, with its answers written in the format of :class:`_ScriptedCard`."""

    def __init__(self) -> None:
        self.card, _leaf = make_card(_pki(), "FIRMANTE")
        self.atr = self.card.atr
        self.script = bytearray()

    def transmit(self, apdu: bytes | bytearray) -> tuple[bytes, int]:
        data, status = self.card.transmit(apdu)
        self.script += status.to_bytes(2, "big") + len(data).to_bytes(2, "big") + data
        return data, status

    def close(self) -> None:
        pass


def _card_seeds() -> list[bytes]:
    """A whole session with the simulator: the certificate read twice (the slot the target
    asks for first has no file), the PIN and a signature."""
    recorder = _Recorder()
    with DnieV2Token(recorder) as token:
        with suppress(BerignaError):
            token.read_certificate(CertificateSlot.AUTHENTICATION)
        token.signing_certificate()
        token.verify_pin(Pin("123456"))
        token.sign_digest(hashlib.sha256(b"berigna").digest())
    return [bytes(recorder.script)]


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
    "tarjeta": _card_seeds,
}


def seeds(target: str) -> list[bytes]:
    """Valid inputs to mutate from: the fuzzer reaches deeper starting from real structures."""
    return _SEEDS[target]()
