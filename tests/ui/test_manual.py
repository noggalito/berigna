# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 noggalito
"""The Mallard manuals (RF-091) and their contract with the contextual help (BRG-UX-007)."""

import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from berigna.ui.help import HelpTopic

ROOT = Path(__file__).resolve().parents[2]
HELP = ROOT / "help"
MALLARD = "{http://projectmallard.org/1.0/}"
LANGUAGES = {"C": "es-PE", "quz": "quz-PE"}


def pages(language: str) -> dict[str, ET.Element]:
    return {
        # The pages are files of the repository, not untrusted input.
        path.stem: ET.parse(path).getroot()  # noqa: S314
        for path in sorted((HELP / language).glob("*.page"))
    }


def test_both_languages_have_the_same_pages() -> None:
    """Except the administration manual, which is in es_PE only (ADR-0015)."""
    user_manual = {name for name in pages("C") if not name.startswith("administracion")}
    assert user_manual == pages("quz").keys()


def test_the_administration_manual_hangs_from_the_index() -> None:
    """RF-091: both manuals are reached from "Help" in the menu, in the two languages."""
    for language in LANGUAGES:
        sections = {s.get("id") for s in pages(language)["index"].iter(f"{MALLARD}section")}
        assert "administracion" in sections
    guides = {
        name: [
            link.get("xref") for link in page.iter(f"{MALLARD}link") if link.get("type") == "guide"
        ]
        for name, page in pages("C").items()
        if name.startswith("administracion")
    }
    assert guides.pop("administracion") == ["index#administracion"]
    assert len(guides) == 6
    assert all(guide == ["administracion"] for guide in guides.values())


def test_the_administration_manual_documents_every_key_with_its_default() -> None:
    schema = ET.parse(ROOT / "data" / "com.noggalito.Berigna.gschema.xml")  # noqa: S314
    keys = {k.get("name"): (k.findtext("default") or "").strip() for k in schema.iter("key")}
    page = pages("C")["administracion-claves"]
    documented = {}
    for row in [*page.iter(f"{MALLARD}tr"), *page.iter(f"{MALLARD}item")]:
        codes = [code.text for code in row.iter(f"{MALLARD}code")]
        if codes:
            documented[codes[0]] = codes[1]
    assert documented == keys


def test_the_keys_documented_as_without_effect_are_those_the_code_never_reads() -> None:
    code = "".join(p.read_text(encoding="utf-8") for p in (ROOT / "src").rglob("*.py"))
    schema = ET.parse(ROOT / "data" / "com.noggalito.Berigna.gschema.xml")  # noqa: S314
    unread = {k.get("name") for k in schema.iter("key") if f'"{k.get("name")}"' not in code}
    (section,) = (
        s
        for s in pages("C")["administracion-claves"].iter(f"{MALLARD}section")
        if s.get("id") == "sin-efecto"
    )
    listed = {next(i.iter(f"{MALLARD}code")).text for i in section.iter(f"{MALLARD}item")}
    assert listed == unread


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
        text = path.read_text(encoding="utf-8")
        # The identifiers of the settings are not the name of the program.
        for identifier in ("com.noggalito.Berigna", "com/noggalito/Berigna"):
            text = text.replace(identifier, "")
        assert "Berigna" not in text, path.name


def test_meson_installs_every_page() -> None:
    listed = (HELP / "meson.build").read_text(encoding="utf-8")
    for name in pages("C"):
        assert f"'{name}'" in listed, name
