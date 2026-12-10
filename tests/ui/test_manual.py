# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 noggalito
"""The Mallard user manual (RF-091) and its contract with the contextual help (BRG-UX-007)."""

import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from berigna.ui.help import HelpTopic

HELP = Path(__file__).resolve().parents[2] / "help"
MALLARD = "{http://projectmallard.org/1.0/}"
LANGUAGES = {"C": "es-PE", "quz": "quz-PE"}


def pages(language: str) -> dict[str, ET.Element]:
    return {
        # The pages are files of the repository, not untrusted input.
        path.stem: ET.parse(path).getroot()  # noqa: S314
        for path in sorted((HELP / language).glob("*.page"))
    }


def test_both_languages_have_the_same_pages() -> None:
    assert pages("C").keys() == pages("quz").keys()


def test_every_help_topic_has_its_page() -> None:
    for language in LANGUAGES:
        assert {topic.value for topic in HelpTopic} <= pages(language).keys()


@pytest.mark.parametrize("language", LANGUAGES)
def test_each_page_is_named_after_its_id_and_language(language: str) -> None:
    for name, page in pages(language).items():
        assert page.get("id") == name
        assert page.get("{http://www.w3.org/XML/1998/namespace}lang") == LANGUAGES[language]


@pytest.mark.parametrize("language", LANGUAGES)
def test_links_point_to_existing_pages(language: str) -> None:
    found = pages(language)
    for page in found.values():
        for link in page.iter(f"{MALLARD}link"):
            target = link.get("xref")
            if target:
                assert target.split("#")[0] in found, target


@pytest.mark.parametrize("language", LANGUAGES)
def test_the_name_is_always_lowercase(language: str) -> None:
    """Brand manual: «berigna», also at the start of a sentence."""
    for path in [*(HELP / language).glob("*.page"), *(HELP / language).glob("*.xml")]:
        assert "Berigna" not in path.read_text(encoding="utf-8"), path.name


def test_meson_installs_every_page() -> None:
    listed = (HELP / "meson.build").read_text(encoding="utf-8")
    for name in pages("C"):
        assert f"'{name}'" in listed, name
