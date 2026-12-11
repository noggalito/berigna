# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 noggalito
"""Stand-ins for the dialogs of the interface."""

from berigna.core.token.pin import Pin
from berigna.core.validation import SignerCheck


class PinPrompt:
    """Stands in for the UI dialog; records what it was shown."""

    def __init__(self, answer: str | None = "123456") -> None:
        self.answer = answer
        self.shown: list[SignerCheck] = []
        self.tries: list[int | None] = []
        self.pins: list[Pin] = []

    def __call__(self, check: SignerCheck, tries: int | None = None) -> Pin | None:
        self.shown.append(check)
        self.tries.append(tries)
        if self.answer is None:
            return None
        pin = Pin(self.answer)
        self.pins.append(pin)
        return pin
