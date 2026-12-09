# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 noggalito
"""Credentials of the TSA in the keyring (RF-062), with libsecret replaced: the CI has no
Secret Service."""

from typing import Any

import gi
import pytest

gi.require_version("Secret", "1")
from gi.repository import GLib, Secret  # noqa: E402

from berigna.ui import credentials  # noqa: E402
from berigna.ui.credentials import Credentials, Keyring, KeyringError  # noqa: E402

URL = "https://tsa.example/tsp"


class FakeSecretService:
    def __init__(self) -> None:
        self.items: dict[str, str] = {}
        self.labels: dict[str, str] = {}
        self.error: GLib.Error | None = None

    def _check(self) -> None:
        if self.error is not None:
            raise self.error

    def lookup(self, schema: Any, attributes: dict[str, str], _cancellable: Any) -> str | None:
        self._check()
        assert schema is credentials.SCHEMA
        return self.items.get(attributes["url"])

    def store(
        self,
        schema: Any,
        attributes: dict[str, str],
        collection: str | None,
        label: str,
        secret: str,
        _cancellable: Any,
    ) -> bool:
        self._check()
        assert collection == Secret.COLLECTION_DEFAULT
        self.items[attributes["url"]] = secret
        self.labels[attributes["url"]] = label
        return True

    def clear(self, schema: Any, attributes: dict[str, str], _cancellable: Any) -> bool:
        self._check()
        return self.items.pop(attributes["url"], None) is not None


@pytest.fixture
def service(monkeypatch: pytest.MonkeyPatch) -> FakeSecretService:
    fake = FakeSecretService()
    monkeypatch.setattr(credentials.Secret, "password_lookup_sync", fake.lookup)
    monkeypatch.setattr(credentials.Secret, "password_store_sync", fake.store)
    monkeypatch.setattr(credentials.Secret, "password_clear_sync", fake.clear)
    return fake


def test_store_lookup_and_clear(service: FakeSecretService) -> None:
    keyring = Keyring()
    assert keyring.lookup(URL) is None
    keyring.store(URL, Credentials("usuario", "clave"))
    assert keyring.lookup(URL) == Credentials("usuario", "clave")
    assert keyring.lookup("https://otra.example/tsp") is None  # bound to the address
    assert service.labels[URL] == f"berigna: {URL}"  # what the keyring manager shows
    assert "clave" not in repr(keyring.lookup(URL))
    keyring.clear(URL)
    assert keyring.lookup(URL) is None


@pytest.mark.parametrize("secret", ["no es JSON", "[]", '{"username": "u"}', "null"])
def test_a_secret_berigna_did_not_write_counts_as_absent(
    service: FakeSecretService, secret: str
) -> None:
    service.items[URL] = secret
    assert Keyring().lookup(URL) is None


def test_a_keyring_that_cannot_be_used_is_a_keyring_error(service: FakeSecretService) -> None:
    service.error = GLib.Error("the collection is locked")
    keyring = Keyring()
    for call in (
        lambda: keyring.lookup(URL),
        lambda: keyring.store(URL, Credentials("usuario", "clave")),
        lambda: keyring.clear(URL),
    ):
        with pytest.raises(KeyringError, match="locked"):
            call()
