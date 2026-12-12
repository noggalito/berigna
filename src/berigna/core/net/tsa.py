# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 noggalito
"""RFC 3161 time-stamping client (RF-062).

The protocol work (request with nonce, check of status, nonce and message imprint) is pyHanko's
``requests`` client, ``HTTPTimeStamper`` of ``pyhanko.sign.timestamps.requests_client``; this
module adds the configuration berigna exposes and a probe that is run before the PIN is
requested, so an unreachable TSA does not cost the user a PIN entry.
"""

import asyncio
import hashlib
import threading
import urllib.parse
from dataclasses import dataclass, field

import requests
from asn1crypto import cms, tsp
from asn1crypto import x509 as asn1_x509
from pyhanko.sign.general import extract_signer_info
from pyhanko.sign.timestamps import TimeStamper
from pyhanko.sign.timestamps.common_utils import TimestampRequestError, handle_tsp_response

# The requests client under the name it has in every pyHanko from 0.25 to 0.38: from 0.37,
# ``pyhanko.sign.timestamps.HTTPTimeStamper`` is the aiohttp one, which berigna does not use
# (ADR-0013: aiohttp is not a dependency) and whose ``auth`` is not a requests tuple (R-DES-08).
from pyhanko.sign.timestamps.requests_client import HTTPTimeStamper
from pyhanko.sign.validation.errors import SignatureValidationError
from pyhanko.sign.validation.generic_cms import extract_certs_for_validation, validate_sig_integrity

from berigna.core.errors import (
    UNREADABLE_DATA,
    TsaAuthenticationError,
    TsaError,
    TsaInsecureCredentialsError,
    TsaQuotaExhaustedError,
)


@dataclass(frozen=True)
class TsaSettings:
    """Where and how to reach a TSA (preferences, RF-062)."""

    url: str
    timeout: float = 10.0
    username: str | None = None
    password: str | None = field(default=None, repr=False)


# What a damaged answer raises in asn1crypto and pyHanko (R-DES-07: the mutations of the
# answer reached the user as ERR-000 or, worse, as a signature written with a broken token).
_UNREADABLE: tuple[type[Exception], ...] = (*UNREADABLE_DATA, SignatureValidationError)


def token_certificates(signed_data: cms.SignedData) -> list[asn1_x509.Certificate]:
    """The certificates a time-stamp token carries (none if the TSA did not embed them)."""
    choices = signed_data["certificates"]
    if not choices.native:
        return []
    return [choice.chosen for choice in choices if choice.name == "certificate"]


def check_token(token: cms.ContentInfo, message_digest: bytes, md_algorithm: str) -> None:
    """Raise :class:`TimestampRequestError` unless ``token`` can be read in full and is
    signed, by the certificate it carries, over a ``TSTInfo`` with ``message_digest``
    computed with ``md_algorithm``.

    pyHanko checks the status and the nonce of the answer, not the token's own signature: an
    answer damaged on the way (the TSA answers over plain HTTP) would be written into the
    signature, which would then be TOTAL-FAILED. This catches damage, not forgery: a token
    signed by someone else's certificate passes here, and the validation of the signature
    shows it (a TSA that is not trusted, INDETERMINATE)."""
    try:
        token.native  # noqa: B018 - asn1crypto parses lazily: every field, now
        signed_data = token["content"]
        signer = extract_certs_for_validation(signed_data).signer_cert
        signer_info = extract_signer_info(signed_data)
        content = signed_data["encap_content_info"]
        raw = bytes(content["content"])
        digest = hashlib.new(signer_info["digest_algorithm"]["algorithm"].native, raw).digest()
        intact, valid = validate_sig_integrity(
            signer_info,
            signer,
            expected_content_type=content["content_type"].native,
            actual_digest=digest,
        )
        message_imprint = content["content"].parsed["message_imprint"]
        imprint = message_imprint["hashed_message"].native
        imprint_algorithm = message_imprint["hash_algorithm"]["algorithm"].native
    except _UNREADABLE as exc:
        raise TimestampRequestError(f"the time-stamp token cannot be read: {exc}") from exc
    if not (intact and valid):
        raise TimestampRequestError("the signature of the time-stamp token does not verify")
    if imprint != message_digest or imprint_algorithm != md_algorithm:
        raise TimestampRequestError("the time-stamp token is not over the requested digest")


class _HttpTimeStamper(HTTPTimeStamper):
    """pyHanko's client with the request made in the calling thread.

    pyHanko sends it through ``asyncio.to_thread``, whose worker threads are not daemons: a
    hung TSA would keep the whole application from exiting. Same checks as pyHanko's.
    """

    async def async_request_tsa_response(self, req: tsp.TimeStampReq) -> tsp.TimeStampResp:
        if self.auth is not None and not sends_credentials_safely(self.url):  # AM-20
            raise TsaInsecureCredentialsError(
                "the TSA has credentials but no https:// address: they are not sent in clear"
            )
        try:
            response = requests.post(
                self.url,
                req.dump(),
                headers=self.request_headers(),
                auth=self.auth,
                timeout=self.timeout,
            )
        except OSError as exc:
            raise TimestampRequestError("Error in communication with timestamp server") from exc
        if response.status_code in (401, 403):  # RF-062: a TSA with credentials
            raise TsaAuthenticationError(
                f"the TSA refused the credentials (HTTP {response.status_code})"
            )
        if response.status_code == 402:  # a commercial TSA whose bag of time-stamps is used up
            raise TsaQuotaExhaustedError("the bag of time-stamps of the TSA is used up (HTTP 402)")
        if response.headers.get("Content-Type") != "application/timestamp-reply":
            raise TimestampRequestError("Timestamp server response is malformed.", response)
        try:
            return tsp.TimeStampResp.load(response.content)
        except ValueError as exc:
            raise TimestampRequestError(f"the answer of the TSA cannot be read: {exc}") from exc

    async def async_timestamp(self, message_digest: bytes, md_algorithm: str) -> cms.ContentInfo:
        """pyHanko's (request, answer, status and nonce), and then the token itself is
        checked (:func:`check_token`). Only the reading of the answer is the TSA's fault: an
        error while building the request is not reported as one."""
        nonce, request = self.request_cms(message_digest, md_algorithm)  # type: ignore[no-untyped-call]
        answer = await self.async_request_tsa_response(request)
        try:
            token: cms.ContentInfo = handle_tsp_response(answer, nonce)
        except _UNREADABLE as exc:
            raise TimestampRequestError(f"the answer of the TSA cannot be read: {exc}") from exc
        check_token(token, message_digest, md_algorithm)
        return token


def http_timestamper(settings: TsaSettings) -> TimeStamper:
    if not settings.url.startswith(("http://", "https://")):
        raise TsaError(f"not an HTTP(S) URL: {settings.url!r}")
    auth = (settings.username, settings.password or "") if settings.username else None
    return _HttpTimeStamper(  # type: ignore[no-untyped-call]
        settings.url,
        https=settings.url.startswith("https://"),
        timeout=settings.timeout,
        auth=auth,
    )


def sends_credentials_safely(url: str) -> bool:
    """Whether a user name and password may go to ``url`` (AM-20): over HTTPS, or to this
    very computer, where they never reach the network."""
    parts = urllib.parse.urlsplit(url)
    return parts.scheme == "https" or (
        parts.scheme == "http" and parts.hostname in ("localhost", "127.0.0.1", "::1")
    )


PROBE_DIGEST = "sha256"  # the digest of the test token: pyHanko keeps it by algorithm


def probe(
    timestamper: TimeStamper, md_algorithm: str = PROBE_DIGEST, deadline: float = 30.0
) -> None:
    """Obtain one time-stamp over a dummy digest; raise :class:`TsaError` if that fails.

    pyHanko caches the answer and reuses it to reserve space in the signature.

    ``deadline`` bounds the whole exchange. The ``requests`` timeout applies to each network
    operation, not to the request: with a broken IPv6 route, urllib3 waits that long for every
    IPv6 address of the TSA before trying IPv4 (seen with freetsa.org, 2026-10-27). The request
    runs in a daemon thread that is left behind if it does not finish in time.
    """
    outcome: list[BaseException | None] = []

    def request() -> None:
        try:
            asyncio.run(timestamper.async_dummy_response(md_algorithm))
            outcome.append(None)
        except Exception as exc:  # reported below as what it is, not as a timeout
            outcome.append(exc)

    worker = threading.Thread(target=request, name="berigna-tsa-probe", daemon=True)
    worker.start()
    worker.join(deadline)
    if not outcome:
        raise TsaError(f"the TSA did not answer within {deadline:g} s")
    if isinstance(outcome[0], TsaError):  # already says what went wrong (ERR-316 to ERR-318)
        raise outcome[0]
    if outcome[0] is not None:
        raise TsaError(f"the TSA did not issue a time-stamp: {outcome[0]}") from outcome[0]
