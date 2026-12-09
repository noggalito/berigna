# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 noggalito
"""User name and password of the TSA in the keyring of the session (RF-062).

They never go to GSettings (manejo del PIN y de las credenciales §3): the Secret Service keeps
them, under the address of the TSA. A credential is looked up by that address, so changing the
address in the preferences never sends the user name and password to another server.
"""

import json
from dataclasses import dataclass, field
from typing import Protocol

import gi

gi.require_version("Secret", "1")
from gi.repository import GLib, Secret  # noqa: E402

SCHEMA = Secret.Schema.new(
    "com.noggalito.Berigna.Tsa",
    Secret.SchemaFlags.NONE,
    {"url": Secret.SchemaAttributeType.STRING},
)


class KeyringError(Exception):
    """The keyring of the session cannot be used (no Secret Service, locked, refused)."""


@dataclass(frozen=True)
class Credentials:
    username: str
    password: str = field(repr=False)


class CredentialStore(Protocol):
    def lookup(self, url: str) -> Credentials | None: ...

    def store(self, url: str, credentials: Credentials) -> None: ...

    def clear(self, url: str) -> None: ...


class Keyring:
    """The Secret Service of the session (GNOME Keyring, KWallet). Synchronous: unlocking the
    keyring may show a prompt of the desktop, never one of berigna."""

    def lookup(self, url: str) -> Credentials | None:
        try:
            secret = Secret.password_lookup_sync(SCHEMA, {"url": url}, None)
        except GLib.Error as exc:
            raise KeyringError(exc.message) from exc
        if secret is None:
            return None
        try:
            stored = json.loads(secret)
            return Credentials(str(stored["username"]), str(stored["password"]))
        except (ValueError, KeyError, TypeError):  # not written by berigna: as if absent
            return None

    def store(self, url: str, credentials: Credentials) -> None:
        secret = json.dumps({"username": credentials.username, "password": credentials.password})
        label = f"berigna: {url}"
        try:
            Secret.password_store_sync(
                SCHEMA, {"url": url}, Secret.COLLECTION_DEFAULT, label, secret, None
            )
        except GLib.Error as exc:
            raise KeyringError(exc.message) from exc

    def clear(self, url: str) -> None:
        try:
            Secret.password_clear_sync(SCHEMA, {"url": url}, None)
        except GLib.Error as exc:
            raise KeyringError(exc.message) from exc
