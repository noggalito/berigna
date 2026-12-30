# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 noggalito
"""Fetchers of revocation data shared by the signer check, signing and verification.

Two rules apply everywhere berigna goes online for OCSP or CRLs:

- the CRL of an end-entity certificate is not downloaded to sign: for the DNIe it weighs
  ~109 MB (RF-063). End-entity certificates are checked with OCSP; CRLs are fetched for CAs.
  When verifying, it is the fallback if OCSP gave no answer (issue #161: RENIEC's took 5 to
  20 s), up to ``SIGNER_CRL_LIMIT``: that of the ECEP-RENIEC CA Class 3 weighs 331 KB, and
  that of the DNIe is refused by its ``Content-Length``, without reading it.
  The other exception is a time-stamping unit (extended key usage ``timeStamping``): some
  accredited TSAs publish only a CRL for it, of a few hundred bytes, and without it B-LT
  cannot be reached (2026-12-10). Its CRL is capped at ``TSA_CRL_LIMIT``.
- every answer is read up to a size limit (AM-22 of BRG-SEG-001): CRLs of a CA up to
  ``CA_CRL_LIMIT`` (RENIEC's weigh under 1 KB), OCSP responses and certificates of the
  authority information access up to ``RESPONSE_LIMIT``. Most of them travel over plain HTTP:
  without the limit, whoever sits on the path could answer with gigabytes and exhaust memory.
- a failed request is retried once after a short pause. RENIEC's services have failed the
  first request after a while without use and answered the next one in ~1 s (R-17).

CRLs are downloaded here instead of with pyhanko-certvalidator 0.26.3 (Debian 13), which has two
faults that turned a slow mirror into a failed check (2026-10-27): it raises if any distribution
point fails even when another one answered (``crl_job_results_as_completed`` never records a
success in 0.26.3 — fixed upstream since 0.28.0, cf. pyHanko issue #903), and it caches failed
downloads, so a retry repeats the failure (still the case upstream as of issue #903). RENIEC
publishes each
CA's CRL on two mirrors; ``crl2.reniec.gob.pe`` takes ~15 s to answer the first request after a
while without use. Here every distribution point is tried at once and the first CRL that
arrives is used (mirrors publish the same CRL). Each download runs in a daemon thread of its
own: the slow mirror is not waited for, neither by the check nor when the event loop or the
application exits (``asyncio.to_thread`` workers would hold both).

The delays come from TCP connection set-up: RENIEC's network drops connection attempts
intermittently (measured: connections to ``crl2`` that take 12.6 or 15.25 s, the times of the
third and fourth SYN retransmission, and OCSP connections that time out at 15 s). Hence:

- mirrors are hedged, not raced: the next distribution point is only tried if the previous one
  has not answered within :data:`HEDGE_DELAY`, so the usual case opens a single connection;
- the connection time-out (:data:`CONNECT_TIMEOUT`) is separate from the read time-out and
  long enough to wait for the retransmission at 15 s: a slow answer instead of a failed check;
- an OCSP request whose connection timed out after that wait is not retried: the responder has
  been seen refusing connections for longer than that, and the retry only doubled the wait.
"""

import asyncio
import functools
import threading
from collections.abc import Callable, Iterable
from typing import Any

import requests
from asn1crypto import crl as asn1_crl
from asn1crypto import ocsp as asn1_ocsp
from asn1crypto import pem
from asn1crypto import x509 as asn1_x509
from pyhanko_certvalidator.errors import CRLFetchError, OCSPFetchError
from pyhanko_certvalidator.fetchers.api import (
    CRLFetcher,
    FetcherBackend,
    Fetchers,
    OCSPFetcher,
)
from pyhanko_certvalidator.fetchers.requests_fetchers.cert_fetch_client import (
    RequestsCertificateFetcher,
)
from pyhanko_certvalidator.fetchers.requests_fetchers.ocsp_client import RequestsOCSPFetcher
from pyhanko_certvalidator.util import issuer_serial

RETRY_PAUSE = 0.5  # seconds
HEDGE_DELAY = 2.0  # seconds before trying the next CRL mirror
TSA_CRL_LIMIT = 1024 * 1024  # bytes; the CRL of a time-stamping unit, never that of the DNIe
SIGNER_CRL_LIMIT = 5 * 1024 * 1024  # bytes; the CRL that covers a signer, only to verify (#161)
CA_CRL_LIMIT = 10 * 1024 * 1024  # bytes; the CRL of a CA (an ARL): RENIEC's weigh under 1 KB
RESPONSE_LIMIT = 1024 * 1024  # bytes; an OCSP response or a certificate (AIA)
CONNECT_TIMEOUT = 20.0  # seconds; covers the SYN retransmission at 15 s

Timeouts = tuple[float, float]  # (connect, read), as requests takes them


class AnswerTooLargeError(OSError):
    """An answer over its size limit (AM-22)."""


class CrlTooLargeError(CRLFetchError):
    """A CRL over its size limit: its mirrors publish the same one, so none is tried."""


def read_limited(response: requests.Response, limit: int) -> bytes:
    """The body of a streamed ``response``, refused beyond ``limit`` bytes (AM-22); before
    reading it, if its ``Content-Length`` already says so."""
    declared = response.headers.get("Content-Length", "")
    if declared.isdecimal() and int(declared) > limit:
        response.close()
        raise AnswerTooLargeError(f"{response.url}: the answer exceeds {limit} bytes")
    received = bytearray()
    for chunk in response.iter_content(64 * 1024):
        received += chunk
        if len(received) > limit:
            response.close()
            raise AnswerTooLargeError(f"{response.url}: the answer exceeds {limit} bytes")
    return bytes(received)


def _download_crl(
    url: str, timeouts: Timeouts, limit: int = CA_CRL_LIMIT
) -> asn1_crl.CertificateList:
    try:
        response = requests.get(
            url, timeout=timeouts, headers={"Accept": "application/pkix-crl"}, stream=True
        )
        if response.status_code != 200:
            raise CRLFetchError(f"{url}: HTTP {response.status_code}")
        data = read_limited(response, limit)
        if pem.detect(data):
            _, _, data = pem.unarmor(data)
        return asn1_crl.CertificateList.load(data)
    except AnswerTooLargeError as exc:
        raise CrlTooLargeError(f"the CRL is not downloaded: {exc}") from exc
    except (OSError, ValueError) as exc:
        raise CRLFetchError(f"cannot fetch the CRL at {url}: {exc}") from exc


def _in_daemon_thread(
    work: Callable[[], asn1_crl.CertificateList],
) -> asyncio.Future[asn1_crl.CertificateList]:
    loop = asyncio.get_running_loop()
    future: asyncio.Future[asn1_crl.CertificateList] = loop.create_future()

    def deliver(outcome: Any, failed: bool) -> None:
        if future.done():  # cancelled: the check moved on
            return
        if failed:
            future.set_exception(outcome)
        else:
            future.set_result(outcome)

    def run() -> None:
        try:
            outcome, failed = work(), False
        except CRLFetchError as exc:
            outcome, failed = exc, True
        if not loop.is_closed():
            loop.call_soon_threadsafe(deliver, outcome, failed)

    threading.Thread(target=run, name="berigna-crl", daemon=True).start()
    return future


class HedgedCrlFetcher(CRLFetcher):
    """CRLs of CA certificates and of time-stamping units, hedged over the mirrors, one retry
    if none answers. Those of other certificates, only if ``fallback_for`` says so."""

    def __init__(
        self,
        timeouts: Timeouts,
        pause: float = RETRY_PAUSE,
        hedge: float = HEDGE_DELAY,
        download: Callable[[str, Timeouts, int], asn1_crl.CertificateList] = _download_crl,
        fallback_for: Callable[[asn1_x509.Certificate], bool] = lambda cert: False,
    ) -> None:
        self._fallback_for = fallback_for
        self._timeouts = timeouts
        self._pause = pause
        self._hedge = hedge
        self._download = download
        self._by_cert: dict[Any, list[asn1_crl.CertificateList]] = {}

    async def _first(self, urls: list[str], limit: int = CA_CRL_LIMIT) -> asn1_crl.CertificateList:
        """First CRL obtained; the next mirror starts after the hedge delay or a failure."""
        failures: list[CRLFetchError] = []
        pending: set[asyncio.Future[asn1_crl.CertificateList]] = set()
        for index, url in enumerate(urls):
            pending.add(
                _in_daemon_thread(functools.partial(self._download, url, self._timeouts, limit))
            )
            last = index == len(urls) - 1
            while pending:
                done, pending = await asyncio.wait(
                    pending,
                    timeout=None if last else self._hedge,
                    return_when=asyncio.FIRST_COMPLETED,
                )
                for finished in done:
                    try:
                        return finished.result()
                    except CrlTooLargeError:
                        raise
                    except CRLFetchError as exc:
                        failures.append(exc)
                if not last:
                    break  # hedge delay over or a mirror failed: start the next one
        raise failures[-1]

    def _limit(self, cert: Any) -> int:
        """Size limit of the CRL that covers ``cert``; raises if it must not be fetched."""
        if isinstance(cert, asn1_x509.Certificate):
            if cert.ca:
                return CA_CRL_LIMIT
            if _is_time_stamping_unit(cert):
                return TSA_CRL_LIMIT
            if self._fallback_for(cert):
                return SIGNER_CRL_LIMIT
        raise CRLFetchError("the CRL of an end-entity certificate is only a fallback to verify")

    async def fetch(
        self, cert: Any, *, use_deltas: Any = None
    ) -> Iterable[asn1_crl.CertificateList]:
        limit = self._limit(cert)
        key = issuer_serial(cert)
        if key in self._by_cert:
            return self._by_cert[key]
        # What pyhanko-certvalidator's get_relevant_crl_dps did for a certificate; 0.33
        # removed it (R-DES-08).
        points = list(cert.crl_distribution_points)
        if use_deltas:
            points += cert.delta_crl_distribution_points
        urls = [point.url for point in points if point.url.startswith("http")]
        if not urls:
            raise CRLFetchError("the certificate has no HTTP CRL distribution point")
        try:
            found = await self._first(urls, limit)
        except CrlTooLargeError:
            raise
        except CRLFetchError:
            await asyncio.sleep(self._pause)
            found = await self._first(urls, limit)
        self._by_cert[key] = [found]
        return self._by_cert[key]

    def fetched_crls(self) -> Iterable[asn1_crl.CertificateList]:
        return [crl for crls in self._by_cert.values() for crl in crls]

    def fetched_crls_for_cert(self, cert: Any) -> Iterable[asn1_crl.CertificateList]:
        return self._by_cert[issuer_serial(cert)]


def _is_time_stamping_unit(cert: asn1_x509.Certificate) -> bool:
    usages = cert.extended_key_usage_value
    return usages is not None and "time_stamping" in usages.native


def _caused_by_connect_timeout(error: BaseException) -> bool:
    """Whether a connection time-out is anywhere in the chain of causes of ``error``."""
    seen: set[int] = set()
    cause: BaseException | None = error.__cause__ or error.__context__
    while cause is not None and id(cause) not in seen:
        if isinstance(cause, requests.ConnectTimeout):
            return True
        seen.add(id(cause))
        cause = cause.__cause__ or cause.__context__
    return False


class RetryingOcspFetcher(OCSPFetcher):
    """Retries a failed OCSP request once, unless the connection itself timed out."""

    def __init__(self, inner: OCSPFetcher, pause: float = RETRY_PAUSE) -> None:
        self._inner = inner
        self._pause = pause
        self._unanswered: list[Any] = []

    def unanswered(self, cert: asn1_x509.Certificate) -> bool:
        """Whether OCSP cannot tell about ``cert``: it failed, or the certificate has none."""
        return not cert.ocsp_urls or any(
            issuer_serial(failed) == issuer_serial(cert) for failed in self._unanswered
        )

    async def fetch(self, cert: Any, authority: Any) -> asn1_ocsp.OCSPResponse:
        try:
            return await self._fetch(cert, authority)
        except OCSPFetchError:
            self._unanswered.append(cert)
            raise

    async def _fetch(self, cert: Any, authority: Any) -> asn1_ocsp.OCSPResponse:
        try:
            return await self._inner.fetch(cert, authority)
        except OCSPFetchError as exc:
            if _caused_by_connect_timeout(exc):
                raise
            await asyncio.sleep(self._pause)
            return await self._inner.fetch(cert, authority)

    def fetched_responses(self) -> Iterable[asn1_ocsp.OCSPResponse]:
        return self._inner.fetched_responses()

    def fetched_responses_for_cert(self, cert: Any) -> Iterable[asn1_ocsp.OCSPResponse]:
        return self._inner.fetched_responses_for_cert(cert)


class _CappedRequests:
    """The GET and POST of pyhanko-certvalidator's ``requests`` fetchers, with the body read
    up to :data:`RESPONSE_LIMIT` (AM-22). Same headers, time-outs and errors as theirs."""

    user_agent: str
    per_request_timeout: Any

    def _request(self, method: str, url: str, headers: dict[str, str], data: Any) -> Any:
        def task() -> requests.Response:
            response = requests.request(
                method,
                url,
                headers=headers,
                data=data,
                timeout=self.per_request_timeout,
                stream=True,
            )
            if response.status_code != 200:
                response.close()
                raise requests.RequestException(f"status code {response.status_code}")
            try:
                body = read_limited(response, RESPONSE_LIMIT)
            except OSError as exc:
                raise requests.RequestException(str(exc)) from exc
            response._content = body  # what .content returns from now on
            return response

        return asyncio.to_thread(task)

    def _get(self, url: str, *, acceptable_content_types: Iterable[str]) -> Any:
        headers = {"Accept": ",".join(acceptable_content_types), "User-Agent": self.user_agent}
        return self._request("GET", url, headers, None)

    def _post(
        self,
        url: str,
        data: bytes,
        *,
        content_type: str,
        acceptable_content_types: Iterable[str],
    ) -> Any:
        headers = {
            "Accept": ",".join(acceptable_content_types),
            "User-Agent": self.user_agent,
            "Content-Type": content_type,
        }
        return self._request("POST", url, headers, data)


class CappedOcspFetcher(_CappedRequests, RequestsOCSPFetcher):
    """pyhanko-certvalidator's OCSP client, with the response capped (AM-22)."""


class CappedCertificateFetcher(_CappedRequests, RequestsCertificateFetcher):
    """pyhanko-certvalidator's AIA client, with each certificate capped (AM-22)."""


class RevocationFetcherBackend(FetcherBackend):
    """HTTP fetchers (``requests``) with the rules of this module; ``crl_fallback`` allows
    the CRL of a signer whose OCSP does not answer (only to verify, RF-063)."""

    def __init__(self, timeout: float, *, crl_fallback: bool = False) -> None:
        self._crl_fallback = crl_fallback
        self._timeouts: Timeouts = (max(CONNECT_TIMEOUT, timeout), timeout)

    def get_fetchers(self) -> Fetchers:
        # pyHanko hands per_request_timeout to requests, which accepts (connect, read).
        client = CappedOcspFetcher(per_request_timeout=self._timeouts)  # type: ignore[no-untyped-call]
        # the pause read here, not when the module loads: the tests of damaged answers
        # set it to 0 (tests/support/net.py)
        ocsp = RetryingOcspFetcher(client, pause=RETRY_PAUSE)
        return Fetchers(
            ocsp_fetcher=ocsp,
            crl_fetcher=HedgedCrlFetcher(
                self._timeouts,
                pause=RETRY_PAUSE,
                fallback_for=ocsp.unanswered if self._crl_fallback else lambda cert: False,
            ),
            cert_fetcher=CappedCertificateFetcher(  # type: ignore[no-untyped-call]
                per_request_timeout=self._timeouts
            ),
        )


def revocation_fetchers(timeout: float) -> Fetchers:
    return RevocationFetcherBackend(timeout).get_fetchers()
