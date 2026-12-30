# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 noggalito
"""Settings of the ETSI EN 319 102-1 processes shared by the PDF, CAdES and XAdES verifiers.

The indication of a signature and its subindication (§5.2), the report of a time-stamp
(§5.4) and the chain diagnosis that names the error pyHanko folds into
``CERTIFICATE_CHAIN_GENERAL_FAILURE`` (§5.2.6) live here, next to the validation
specification: the trust store, the algorithm policies (ACR-18) and the rules of revocation
data (RF-053, RF-063).
"""

import asyncio
import dataclasses
import datetime as dt
import enum
import hashlib
import inspect
import logging
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any, Protocol

from asn1crypto import cms
from asn1crypto import x509 as asn1_x509
from cryptography import x509
from pyhanko.sign.ades.report import AdESFailure, AdESIndeterminate, AdESPassed
from pyhanko.sign.general import (
    MultivaluedAttributeError,
    NonexistentAttributeError,
    find_unique_cms_attribute,
)
from pyhanko.sign.validation import ades
from pyhanko.sign.validation.errors import SignatureValidationError
from pyhanko.sign.validation.policy_decl import (
    LocalKnowledge,
    RevinfoOnlineFetchingRule,
    RevocationInfoGatheringSpec,
    SignatureValidationSpec,
    bootstrap_validation_data_handlers,
)
from pyhanko.sign.validation.settings import KeyUsageConstraints
from pyhanko_certvalidator import CertificateValidator
from pyhanko_certvalidator.context import CertValidationPolicySpec
from pyhanko_certvalidator.errors import (
    ExpiredError,
    InsufficientRevinfoError,
    NotYetValidError,
    ValidationError,
)
from pyhanko_certvalidator.ltv.types import ValidationTimingInfo
from pyhanko_certvalidator.policy_decl import (
    CertRevTrustPolicy,
    RevocationCheckingPolicy,
    RevocationCheckingRule,
)
from pyhanko_certvalidator.registry import SimpleTrustManager
from pyhanko_certvalidator.revinfo.archival import CRLContainer, OCSPContainer

from berigna.core.certs import to_asn1, to_cryptography
from berigna.core.errors import UNREADABLE_DATA
from berigna.core.net.fetchers import RevocationFetcherBackend
from berigna.core.trust import TrustStore
from berigna.core.validation.algorithms import algorithm_policy, signature_algorithm_policy

VERIFICATION_POLICY = RevocationCheckingPolicy(
    ee_certificate_rule=RevocationCheckingRule.CRL_OR_OCSP_REQUIRED,
    intermediate_ca_cert_rule=RevocationCheckingRule.CRL_REQUIRED,
)


class Indication(enum.Enum):
    """Main indication of ETSI EN 319 102-1 §5.1.3."""

    TOTAL_PASSED = "TOTAL-PASSED"
    TOTAL_FAILED = "TOTAL-FAILED"
    INDETERMINATE = "INDETERMINATE"


@dataclass(frozen=True)
class TimestampReport:
    """A signature time-stamp or a document time-stamp (RF-053)."""

    indication: Indication
    subindication: str | None
    time: dt.datetime | None  # the time certified by the TSA; None if unreadable
    tsa: x509.Certificate | None
    field_name: str | None = None  # set for document time-stamps


GENERIC_CHAIN_FAILURE = "CERTIFICATE_CHAIN_GENERAL_FAILURE"
log = logging.getLogger(__name__)
# What pyHanko, asn1crypto and cryptography raise on a signature they cannot process (AM-05),
# one list for the three verifiers (review of the increment 8: CAdES and PDF lacked what
# XAdES had); each verifier adds the exceptions of its own parser. AttributeError: pyHanko
# 0.25.1 looks a digest algorithm up with getattr (``get_pyca_cryptography_hash``), so an
# OID it does not know in a time-stamp raises it (R-DES-18, DP-20 option A). IndexError comes
# from asn1crypto's lazy parsing, and UNREADABLE_DATA has InvalidVersion, from a certificate
# with a mutated version. UnboundLocalError: asn1crypto computes the size of a public key
# only for RSA, DSA and EC, and fails that way on a certificate with another algorithm
# (found by fuzzing CAdES on 2026-12-11, AM-14); it stays out of UNREADABLE_DATA so that the
# card driver does not hide its own bugs behind it.
MALFORMED: tuple[type[Exception], ...] = (
    SignatureValidationError,
    UnboundLocalError,
    *UNREADABLE_DATA,
)


class _Report(Protocol):
    @property
    def subindication(self) -> str | None: ...


def _format_failures(report: _Report) -> int:
    """FORMAT_FAILUREs of ``report`` and of the time-stamps it carries (signature and
    archive time-stamps validate the TSA with the network too: review of R-DES-07)."""
    parts = [report, getattr(report, "timestamp", None), *getattr(report, "archive_timestamps", ())]
    return sum(1 for part in parts if part is not None and part.subindication == "FORMAT_FAILURE")


def offline_on_format_failure[R: _Report](
    verify: Callable[["Context"], R], context: "Context"
) -> R:
    """``verify`` with ``context``; if that has a FORMAT_FAILURE (in the signature or in one
    of its time-stamps) and the revocation data came from the network, ``verify`` again
    without it (R-DES-07).

    A damaged OCSP response or CRL from the network (corrupted, or altered by whoever sits
    on its plain HTTP) can make pyhanko-certvalidator raise past its own errors, which reads
    as a signature that cannot be processed: an intact signature would be shown as
    TOTAL-FAILED. Failures that go away without the network are the network's: the result
    without it stands (INDETERMINATE when revocation cannot be established; the validation
    data the file carries still count). Those that stay are the signature's own."""
    report = verify(context)
    failures = _format_failures(report)
    if not context.online or not failures:
        return report
    offline = verify(dataclasses.replace(context, online=False))
    if _format_failures(offline) >= failures:
        return report
    log.warning(
        "revocation data from the network could not be processed; result without it: %s",
        offline.subindication or "TOTAL_PASSED",
    )
    return offline


def log_malformed(exc: BaseException) -> None:
    """Keep in the technical log why a signature is TOTAL-FAILED/FORMAT_FAILURE. An
    AttributeError may also be a defect of berigna: its traceback goes to the log, so that it
    is not hidden; the result is a failure either way, never a false valid (DP-20)."""
    log.warning(
        "signature that cannot be processed: %s: %s",
        type(exc).__name__,
        exc,
        exc_info=isinstance(exc, AttributeError),
    )


@dataclass(frozen=True)
class Context:
    """What every signature of one file is validated with."""

    store: TrustStore
    extra_ocsps: list[Any]  # DER supplied by the caller, beyond the file itself
    extra_crls: list[Any]
    timing: ValidationTimingInfo
    tolerance: dt.timedelta
    online: bool
    timeout: float


def _as_asn1(certificates: Sequence[Any]) -> list[asn1_x509.Certificate]:
    """The certificates as asn1crypto values: the ones already asn1 (from a CMS or a DSS)
    stay as they are, the cryptography ones convert."""
    return [
        certificate if isinstance(certificate, asn1_x509.Certificate) else to_asn1(certificate)
        for certificate in certificates
    ]


def _with_present_poe(
    knowledge: LocalKnowledge, timing: ValidationTimingInfo, carried: Sequence[Any] = ()
) -> LocalKnowledge:
    """``knowledge`` with a proof of existence, at the present, for everything it holds.

    berigna holds these objects now, so they exist now (ETSI EN 319 102-1 §5.6.2.3). From
    pyHanko 0.35 the past validation of a signature also runs when it passed at the current
    time, and its time-sliding starts from the wall clock while the POE manager dates an object
    it has not seen yet with the wall clock read later, when it first looks it up: the control
    time ends up microseconds before every POE and a B-LT signature without document
    time-stamps is INDETERMINATE/NO_POE. Dating them at the validation time, read before any
    of that, closes the gap. Validating at a past moment dates them at the real present, as
    pyHanko does, so that it proves nothing more than before. ``carried`` are certificates the
    signature itself carries: pyHanko already knows them, so they get the proof only.
    """
    present = dt.datetime.now(dt.UTC) if timing.point_in_time_validation else timing.validation_time
    carried_knowledge = LocalKnowledge(known_certs=_as_asn1(carried))
    return dataclasses.replace(
        knowledge,
        known_poes=[
            *knowledge.assert_existence_known_at(present),
            *carried_knowledge.assert_existence_known_at(present),
        ],
    )


def validation_spec(
    context: Context,
    known_certs: Sequence[Any],
    ocsps: Sequence[Any],
    crls: Sequence[Any],
    carried: Sequence[Any] = (),
) -> SignatureValidationSpec:
    """The ETSI validation spec: the trust roots of the store, the certificates of the file
    (and of the caller, PDF only) as known rather than trusted, the revocation data of the
    file plus whatever the store gathered; online only if allowed (RF-063)."""
    return SignatureValidationSpec(
        cert_validation_policy=CertValidationPolicySpec(
            trust_manager=SimpleTrustManager.build(
                trust_roots=[to_asn1(c) for c in context.store.roots]
            ),
            revinfo_policy=CertRevTrustPolicy(VERIFICATION_POLICY),
            time_tolerance=context.tolerance,
            algorithm_usage_policy=algorithm_policy(),
        ),
        revinfo_gathering_policy=RevocationInfoGatheringSpec(
            online_fetching_rule=(
                RevinfoOnlineFetchingRule.NO_HISTORICAL_FETCH
                if context.online
                else RevinfoOnlineFetchingRule.LOCAL_ONLY
            ),
            fetcher_backend=RevocationFetcherBackend(context.timeout, crl_fallback=True),
        ),
        local_knowledge=_with_present_poe(
            LocalKnowledge(
                # the roots too: pyHanko's past validation looks up the issuer of a CRL or an
                # OCSP response among the known certificates only, not the trust anchors
                known_certs=_as_asn1([*known_certs, *context.store.roots]),
                known_ocsps=[c for o in ocsps for c in OCSPContainer.load_multi(o)],
                known_crls=[CRLContainer(c) for c in crls],
            ),
            context.timing,
            carried,
        ),
        key_usage_settings=KeyUsageConstraints(key_usage={"non_repudiation"}),
        signature_algorithm_policy=signature_algorithm_policy(),
    )


def indication(subindic: Any) -> tuple[Indication, str | None]:
    """The ETSI main indication and subindication name of a pyHanko AdES result."""
    if isinstance(subindic, AdESPassed):
        return Indication.TOTAL_PASSED, None
    if isinstance(subindic, AdESFailure):
        return Indication.TOTAL_FAILED, subindic.name
    if isinstance(subindic, AdESIndeterminate):
        return Indication.INDETERMINATE, subindic.name
    raise TypeError(f"unexpected AdES subindication {subindic!r}")  # pragma: no cover


def timestamp_report(
    result: "ades.AdESBasicValidationResult[Any]", field_name: str | None = None
) -> TimestampReport:
    """The report of one validated time-stamp (its indication and the time certified)."""
    indicate, subindication = indication(result.ades_subindic)
    status = result.api_status
    return TimestampReport(
        indication=indicate,
        subindication=subindication,
        time=getattr(status, "timestamp", None),
        tsa=to_cryptography(status.signing_cert) if status is not None else None,
        field_name=field_name,
    )


# pyHanko up to 0.34 takes the imprint a time-stamp must cover as bytes; from 0.35, as a
# function of the digest algorithm named in the time-stamp (R-DES-08, ADR-0023).
_IMPRINT_AS_BYTES = inspect.signature(ades.ades_timestamp_validation).parameters[
    "expected_tst_imprint"
].annotation in (bytes, "bytes")


def _expected_imprint(imprint: bytes) -> Any:
    """``imprint`` in the form the installed pyHanko asks for.

    berigna computes the imprint with the algorithm of the time-stamp itself, so the function
    form returns it for any algorithm: one the time-stamp does not name never reaches it, and a
    wrong imprint fails the comparison as it did with bytes.
    """
    if _IMPRINT_AS_BYTES:
        return imprint
    return lambda _algorithm: imprint


def validate_timestamp(
    tst: cms.SignedData,
    imprint: bytes,
    spec: SignatureValidationSpec,
    timing: ValidationTimingInfo,
) -> "ades.AdESBasicValidationResult[Any]":
    """§5.4: one time-stamp token against the imprint it must cover."""
    return asyncio.run(
        ades.ades_timestamp_validation(
            tst, spec, expected_tst_imprint=_expected_imprint(imprint), timing_info=timing
        )
    )


def signature_tst(signer_info: cms.SignerInfo) -> cms.SignedData | None:
    """The ``SignedData`` of the one ``signature-time-stamp`` of ``signer_info``, if any.

    What pyHanko's extract_tst_data did (an internal API, also behind
    ``EmbeddedPdfSignature.attached_timestamp_data``); pyHanko 0.38 has neither (R-DES-08).
    """
    try:
        token = find_unique_cms_attribute(  # type: ignore[no-untyped-call]
            signer_info["unsigned_attrs"], "signature_time_stamp_token"
        )
    except (NonexistentAttributeError, MultivaluedAttributeError):
        return None
    signed_data: cms.SignedData = token["content"]
    return signed_data


def signature_tst_digest(signer_info: cms.SignerInfo) -> bytes | None:
    """The digest of the signature value with the algorithm of its time-stamp's imprint.

    What pyHanko's compute_signature_tst_digest did (an internal API); pyHanko 0.38 removed
    it (R-DES-08). ``None`` when the signature has no time-stamp.
    """
    tst = signature_tst(signer_info)
    if tst is None:
        return None
    imprint = tst["encap_content_info"]["content"].parsed["message_imprint"]
    algorithm: str = imprint["hash_algorithm"]["algorithm"].native
    return hashlib.new(algorithm, signer_info["signature"].native).digest()


def diagnose_chain(
    signed_data: cms.SignedData,
    signer_cert: asn1_x509.Certificate,
    spec: SignatureValidationSpec,
    timing: ValidationTimingInfo,
) -> str:
    """Name the ETSI subindication pyHanko folds into CERTIFICATE_CHAIN_GENERAL_FAILURE.

    pyHanko 0.25.1 reports missing revocation data and an expired CA certificate with that
    generic value; ETSI EN 319 102-1 (§5.2.6) distinguishes them. The chain is validated again
    on its own to see which error comes out. If it passes this time, the first failure was
    transient (a service that did not answer): TRY_LATER as well.
    """
    embedded = [c.chosen for c in signed_data["certificates"] if c.name == "certificate"]
    return diagnose_path(signer_cert, embedded, spec, timing)


def diagnose_path(
    signer_cert: asn1_x509.Certificate,
    intermediates: Sequence[asn1_x509.Certificate],
    spec: SignatureValidationSpec,
    timing: ValidationTimingInfo,
) -> str:
    """:func:`diagnose_chain` for a signature that is not a CMS (XAdES): the certificates the
    signature carries are given as ``intermediates``."""
    handlers = bootstrap_validation_data_handlers(spec, timing_info=timing)
    validation_context = spec.cert_validation_policy.build_validation_context(
        timing_info=timing, handlers=handlers
    )
    validator = CertificateValidator(
        signer_cert, intermediate_certs=list(intermediates), validation_context=validation_context
    )
    try:
        asyncio.run(validator.async_validate_usage({"non_repudiation"}))  # type: ignore[no-untyped-call]
    except InsufficientRevinfoError:
        return "TRY_LATER"
    except NotYetValidError:
        return "NOT_YET_VALID"
    except ExpiredError:
        return "OUT_OF_BOUNDS_NO_POE"
    except ValidationError:
        return GENERIC_CHAIN_FAILURE
    return "TRY_LATER"
