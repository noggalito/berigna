# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 noggalito
"""Test time-stamping units: in memory, failing on demand, and over HTTP on localhost."""

import base64
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from asn1crypto import keys as asn1_keys
from asn1crypto import tsp
from asn1crypto import x509 as asn1_x509
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from pyhanko.sign.timestamps import TimeStamper
from pyhanko.sign.timestamps.common_utils import TimestampRequestError
from pyhanko.sign.timestamps.dummy_client import DummyTimeStamper
from pyhanko_certvalidator.registry import SimpleCertificateStore

from support.pki import Pki


class FlakyTimeStamper(DummyTimeStamper):
    """Answers like a TSA, but fails the calls whose numbers are in ``fail_on`` (1-based).

    pyHanko asks once for a dummy token (size estimation), then for each real time-stamp:
    call 1 is the dummy, 2 the signature time-stamp, 3 the document time-stamp of B-LTA.
    """

    def __init__(self, *args: Any, fail_on: frozenset[int] = frozenset(), **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.fail_on = fail_on
        self.calls = 0

    async def async_timestamp(self, message_digest: bytes, md_algorithm: str) -> Any:
        self.calls += 1
        if self.calls in self.fail_on:
            raise TimestampRequestError("TSA unavailable")
        return await super().async_timestamp(message_digest, md_algorithm)


def _asn1(cert: x509.Certificate) -> asn1_x509.Certificate:
    return asn1_x509.Certificate.load(cert.public_bytes(serialization.Encoding.DER))


def make_timestamper(
    pki: Pki, fail_on: frozenset[int] = frozenset(), *, crl_only: bool = False
) -> tuple[FlakyTimeStamper, x509.Certificate]:
    cert, key = pki.tsa(crl_only=crl_only)
    der_key = key.private_bytes(
        serialization.Encoding.DER,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    embedded = SimpleCertificateStore()  # type: ignore[no-untyped-call]
    embedded.register(_asn1(pki.ca))
    stamper = FlakyTimeStamper(
        tsa_cert=_asn1(cert),
        tsa_key=asn1_keys.PrivateKeyInfo.load(der_key),
        certs_to_embed=embedded,
        fail_on=fail_on,
    )
    return stamper, cert


@contextmanager
def local_tsa(
    stamper: DummyTimeStamper,
    *,
    content_type: str = "application/timestamp-reply",
    answer: Callable[[int, bytes], bytes] | None = None,
    credentials: tuple[str, str] | None = None,
    status: int = 200,
) -> Iterator[str]:
    """Serve ``stamper`` over HTTP on 127.0.0.1 (RFC 3161 §3.4); yields the URL.

    ``answer`` receives the number of the request (from 1) and the DER of the answer, and
    returns what is sent instead: the damaged answers of R-DES-07. With ``credentials``, a
    request without that user name and password gets HTTP 401, as a commercial TSA answers
    (RF-062). Any ``status`` other than 200 is sent with an empty body, as HTTP 402 when the
    bag of time-stamps of a commercial TSA is used up (#109)."""
    requests_seen = [0]

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            body = self.rfile.read(int(self.headers["Content-Length"]))
            if credentials is not None:
                expected = base64.b64encode(":".join(credentials).encode()).decode()
                if self.headers.get("Authorization") != f"Basic {expected}":
                    self.send_response(401)
                    self.send_header("WWW-Authenticate", 'Basic realm="tsa"')
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
            if status != 200:
                self.send_response(status)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            sent = stamper.request_tsa_response(tsp.TimeStampReq.load(body)).dump()
            requests_seen[0] += 1
            if answer is not None:
                sent = answer(requests_seen[0], sent)
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(sent)))
            self.end_headers()
            self.wfile.write(sent)

        def log_message(self, format: str, *args: Any) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}/tsr"
    finally:
        server.shutdown()
        server.server_close()


def unknown_timestamper() -> DummyTimeStamper:
    """A TSA issued by a CA that no store knows and that the token does not carry: the path of
    its certificate cannot be built (PathBuildingError)."""
    import datetime as dt

    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    def name(cn: str) -> x509.Name:
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])

    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name("TSA DESCONOCIDA"))
        .issuer_name(name("CA DESCONOCIDA"))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=30))
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.TIME_STAMPING]), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    der_key = key.private_bytes(
        serialization.Encoding.DER,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    return DummyTimeStamper(
        tsa_cert=_asn1(cert),
        tsa_key=asn1_keys.PrivateKeyInfo.load(der_key),
        certs_to_embed=SimpleCertificateStore(),  # type: ignore[no-untyped-call]
    )


class SwitchingTimeStamper(TimeStamper):
    """The test token from ``first``; the real time-stamps from ``first`` for the first
    ``first_stamps`` of them and from ``later`` after that, as someone between berigna and
    the TSA could answer (R-DES-20)."""

    def __init__(self, first: Any, later: Any, *, first_stamps: int = 0) -> None:
        super().__init__()
        self._first = first
        self._later = later
        self._left = first_stamps

    async def async_dummy_response(self, md_algorithm: str) -> Any:
        return await self._first.async_dummy_response(md_algorithm)

    async def async_timestamp(self, message_digest: bytes, md_algorithm: str) -> Any:
        source = self._first if self._left > 0 else self._later
        self._left -= 1
        return await source.async_timestamp(message_digest, md_algorithm)
