# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 noggalito
"""A credential store in memory, for the tests: the CI has no Secret Service (RF-062)."""

from berigna.ui.credentials import Credentials, KeyringError


class MemoryCredentials:
    """Credentials kept in memory only: for the tests, which have no Secret Service."""

    def __init__(self) -> None:
        self.items: dict[str, Credentials] = {}
        self.fail = False  # every call raises KeyringError, as a locked keyring would

    def _check(self) -> None:
        if self.fail:
            raise KeyringError("the keyring is not available")

    def lookup(self, url: str) -> Credentials | None:
        self._check()
        return self.items.get(url)

    def store(self, url: str, credentials: Credentials) -> None:
        self._check()
        self.items[url] = credentials

    def clear(self, url: str) -> None:
        self._check()
        self.items.pop(url, None)
