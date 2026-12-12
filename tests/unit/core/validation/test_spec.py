# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 noggalito
"""The ETSI validation spec: proof of existence of what berigna already holds (R-DES-08)."""

import datetime as dt

import pytest
from asn1crypto import crl as asn1_crl
from asn1crypto import ocsp as asn1_ocsp
from pyhanko_certvalidator.ltv.poe import digest_for_poe
from pyhanko_certvalidator.ltv.types import ValidationTimingInfo

from berigna.core.certs import to_asn1
from berigna.core.validation.spec import Context, validation_spec
from support.pki import NOW, Pki, build_pki


@pytest.fixture(scope="module")
def pki() -> Pki:
    return build_pki()


def _context(pki: Pki, timing: ValidationTimingInfo) -> Context:
    return Context(
        store=pki.store,
        extra_ocsps=[],
        extra_crls=[],
        timing=timing,
        tolerance=dt.timedelta(minutes=5),
        online=False,
        timeout=1.0,
    )


def _now(when: dt.datetime) -> ValidationTimingInfo:
    return ValidationTimingInfo(
        validation_time=when, best_signature_time=when, point_in_time_validation=False
    )


def test_what_berigna_holds_exists_at_the_validation_time(pki: Pki) -> None:
    """From pyHanko 0.35 the past validation also runs on a signature that passed now, and
    dates an object with the wall clock read when it first looks it up, after the control
    time: a B-LT signature came out INDETERMINATE/NO_POE. Everything berigna holds, and the
    certificates the signature carries, exist at the validation time."""
    leaf = pki.leaf("FIRMANTE POE")
    carried = pki.leaf("CARGADO EN LA FIRMA")
    when = dt.datetime.now(dt.UTC)
    ocsp = asn1_ocsp.OCSPResponse.load(pki.ocsp(leaf))
    arl = asn1_crl.CertificateList.load(pki.arl())
    spec = validation_spec(_context(pki, _now(when)), [pki.ca], [ocsp], [arl], [to_asn1(carried)])
    knowledge = spec.local_knowledge
    poes = {poe.digest: poe.poe_time for poe in knowledge.known_poes}
    holds = [
        *(cert.dump() for cert in knowledge.known_certs),
        *(ocsp.ocsp_response_data.dump() for ocsp in knowledge.known_ocsps),
        *(crl.crl_data.dump() for crl in knowledge.known_crls),
        to_asn1(carried).dump(),
    ]
    assert all(poes.get(digest_for_poe(data)) == when for data in holds)


def test_the_roots_are_known_for_the_past_validation(pki: Pki) -> None:
    """pyHanko's past validation looks up the issuer of a CRL among the known certificates
    only: without the roots, the CRL of the CA finds no issuer when the root is not in the
    file (a B-T signature with its revocation data supplied apart)."""
    spec = validation_spec(_context(pki, _now(dt.datetime.now(dt.UTC))), [], [], [])
    known = {cert.dump() for cert in spec.local_knowledge.known_certs}
    assert all(to_asn1(root).dump() in known for root in pki.store.roots)


def test_a_past_moment_proves_nothing_new(pki: Pki) -> None:
    """Validating at a past moment dates them at the real present, as pyHanko does: berigna
    does not claim that they existed at that moment."""
    before = dt.datetime.now(dt.UTC)
    timing = ValidationTimingInfo(
        validation_time=NOW - dt.timedelta(days=30),
        best_signature_time=NOW - dt.timedelta(days=30),
        point_in_time_validation=True,
    )
    arl = asn1_crl.CertificateList.load(pki.arl())
    spec = validation_spec(_context(pki, timing), [pki.ca], [], [arl])
    assert spec.local_knowledge.known_poes
    assert all(poe.poe_time >= before for poe in spec.local_knowledge.known_poes)
