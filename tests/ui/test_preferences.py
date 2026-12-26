# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 noggalito
"""Preferences (CU-08): general, network and trust; the trusted list in the application."""

from collections.abc import Generator
from pathlib import Path

import pytest
from gi.repository import Gio

from berigna.core.errors import TslError
from berigna.core.net import proxy
from berigna.core.trust import TrustStore
from berigna.core.trust.cache import TslCache
from berigna.core.trust.tsl import TrustedList, load_tsl
from berigna.ui.application import BerignaApplication
from berigna.ui.credentials import Credentials
from berigna.ui.preferences import PreferencesDialog
from conftest import FakeReaders, drive, wait_until
from support.credentials import MemoryCredentials
from support.pki import Pki
from support.tsa import make_timestamper, unknown_timestamper
from support.tsl import Service, TslContent, TslPki, build_tsl, build_tsl_pki


@pytest.fixture(scope="module")
def tsl_pki() -> TslPki:
    return build_tsl_pki()


@pytest.fixture(autouse=True)
def environment(monkeypatch: pytest.MonkeyPatch) -> dict[str, str]:
    """The proxy goes to a fake environment, never to the one of the test process."""
    fake: dict[str, str] = {}
    monkeypatch.setattr(proxy, "process_environment", lambda: fake)
    return fake


def _preferences(app: BerignaApplication) -> PreferencesDialog:
    assert app.preferences is not None
    return app.preferences


def _open(app: BerignaApplication) -> Generator[None, None, PreferencesDialog]:
    app.activate()
    yield from wait_until(lambda: app.main_window is not None)
    app.activate_action("preferences", None)
    yield from wait_until(lambda: app.preferences is not None)
    return _preferences(app)


def test_general_preferences(app: BerignaApplication, tmp_path: Path) -> None:
    toasts: list[str] = []

    def script(app: BerignaApplication) -> Generator[None, None, None]:
        dialog = yield from _open(app)
        dialog.toast = toasts.append  # type: ignore[method-assign]
        settings = app.settings
        assert settings is not None
        # The chosen value is the subtitle, in full, from the start (it used to be cut).
        assert dialog.level.get_subtitle() == "Validación a largo plazo (B-LT)"
        dialog.level.set_selected(3)  # Basic
        assert settings.get_string("default-level") == "B-B"
        assert dialog.level.get_subtitle() == "Básica (B-B)"
        dialog.digest.set_selected(2)
        assert settings.get_string("digest-algorithm") == "sha512"
        dialog.suffix.set_text("-con-firma")
        dialog.suffix.emit("apply")
        assert settings.get_string("output-suffix") == "-con-firma"
        dialog.suffix.set_text("a/b")
        dialog.suffix.emit("apply")
        assert settings.get_string("output-suffix") == "-con-firma"
        dialog.set_folder(str(tmp_path))
        assert dialog.folder.get_subtitle() == str(tmp_path)
        assert dialog.folder_reset.get_visible()
        dialog.folder_reset.emit("clicked")
        assert settings.get_string("output-directory") == ""
        assert dialog.folder.get_subtitle() == "La misma carpeta que el original"
        for key in ("default-level", "digest-algorithm", "output-suffix"):
            settings.reset(key)

    drive(app, script)
    assert toasts == ["El sufijo no puede estar vacío ni contener «/»."]


def test_preferences_open_only_once(app: BerignaApplication) -> None:
    def script(app: BerignaApplication) -> Generator[None, None, None]:
        dialog = yield from _open(app)
        app.activate_action("preferences", None)
        assert app.preferences is dialog
        dialog.force_close()
        yield from wait_until(lambda: app.preferences is None)
        assert dialog.closed

    drive(app, script)


def test_changing_the_language_keeps_the_preferences_open(app: BerignaApplication) -> None:
    def script(app: BerignaApplication) -> Generator[None, None, None]:
        dialog = yield from _open(app)
        old_window = app.main_window
        dialog.language.set_selected(2)  # Runasimi
        assert app.main_window is not old_window
        assert app.preferences is not None
        assert app.preferences is not dialog
        assert app.settings is not None
        assert app.settings.get_string("ui-language") == "quz_PE"
        app.settings.reset("ui-language")

    drive(app, script)


def test_network_preferences(app: BerignaApplication, environment: dict[str, str]) -> None:
    toasts: list[str] = []

    def script(app: BerignaApplication) -> Generator[None, None, None]:
        dialog = yield from _open(app)
        dialog.toast = toasts.append  # type: ignore[method-assign]
        settings = app.settings
        assert settings is not None
        dialog.test_tsa()  # nothing configured yet
        dialog.tsa_url.set_text("ftp://tsa.example")
        dialog.tsa_url.emit("apply")
        dialog.tsa_url.set_text("https://tsa.example/tsp")
        dialog.tsa_url.emit("apply")
        assert settings.get_string("tsa-url") == "https://tsa.example/tsp"
        settings.reset("tsa-url")

        assert not dialog.proxy_url.get_sensitive()
        dialog.proxy.set_selected(1)  # manual
        assert dialog.proxy_url.get_sensitive()
        dialog.proxy_url.set_text("socks5://x:1")
        dialog.proxy_url.emit("apply")
        dialog.proxy_url.set_text("http://proxy.example:3128")
        dialog.proxy_url.emit("apply")
        assert environment["https_proxy"] == "http://proxy.example:3128"
        dialog.proxy.set_selected(2)  # none
        assert environment["NO_PROXY"] == "*"
        settings.set_string("proxy-url", "no-es-una-url")
        settings.set_string("proxy-mode", "manual")  # invalid: the system proxy is used
        assert "NO_PROXY" not in environment
        for key in ("proxy-mode", "proxy-url"):
            settings.reset(key)

    drive(app, script)
    assert toasts == [
        "No hay ninguna autoridad de sellado de tiempo configurada.",
        "La dirección debe empezar por http:// o https://.",
        "La dirección del proxy debe empezar por http:// o https://.",
    ]


def test_tsa_test_button(readers: FakeReaders, pki: Pki) -> None:
    stamper, _cert = make_timestamper(pki)
    app = BerignaApplication(
        status_source=lambda: readers,
        trust_store=lambda: pki.store,
        timestamper=lambda: stamper,
        online=False,
        unique=False,
    )
    toasts: list[str] = []

    def script(app: BerignaApplication) -> Generator[None, None, None]:
        dialog = yield from _open(app)
        dialog.toast = toasts.append  # type: ignore[method-assign]
        dialog.test_tsa()
        assert not dialog.tsa_test.get_sensitive()
        yield from wait_until(lambda: bool(toasts), 10)
        assert dialog.tsa_test.get_sensitive()

    drive(app, script)
    assert toasts == ["La autoridad de sellado de tiempo respondió y es de confianza."]


def test_tsa_test_button_with_a_tsa_that_is_not_trusted(readers: FakeReaders, pki: Pki) -> None:
    """R-DES-20: "Test" says what signing will find (ERR-314), not only that it answers."""
    stamper = unknown_timestamper()
    app = BerignaApplication(
        status_source=lambda: readers,
        trust_store=lambda: pki.store,
        timestamper=lambda: stamper,
        online=False,
        unique=False,
    )
    toasts: list[str] = []

    def script(app: BerignaApplication) -> Generator[None, None, None]:
        dialog = yield from _open(app)
        dialog.toast = toasts.append  # type: ignore[method-assign]
        dialog.test_tsa()
        yield from wait_until(lambda: bool(toasts), 10)

    drive(app, script)
    assert toasts == [
        "La autoridad de sellado de tiempo no es de confianza: su certificado no viene de una "
        "entidad acreditada (IOFE o lista de confianza de INDECOPI), no es para sellos de "
        "tiempo, venció o fue revocado. Revisa la TSA en Preferencias o firma sin sello de "
        "tiempo (B-B)."
    ]


def _download(tsl_pki: TslPki, pki: Pki, fail: list[bool]):  # type: ignore[no-untyped-def]
    data = build_tsl(tsl_pki, TslContent(sequence=7, services=[Service(pki.ca)]))

    def download(minimum: int | None) -> tuple[TrustedList, bytes]:
        if fail:
            raise TslError("offline")
        return load_tsl(data, minimum_sequence=minimum, root=tsl_pki.root), data

    return download


def test_trusted_list_extends_the_store(
    readers: FakeReaders, pki: Pki, tsl_pki: TslPki, tmp_path: Path
) -> None:
    fail: list[bool] = []
    app = BerignaApplication(
        status_source=lambda: readers,
        tsl_cache=TslCache(tmp_path, root=tsl_pki.root),
        tsl_download=_download(tsl_pki, pki, fail),
        online=False,
        unique=False,
    )
    toasts: list[str] = []

    def script(app: BerignaApplication) -> Generator[None, None, None]:
        yield from wait_until(lambda: app.tsl is not None, 10)
        bundled = len(TrustStore.load_bundled().entries)
        assert len(app.trust_store().entries) == bundled + 1  # the CA of the list
        dialog = yield from _open(app)
        dialog.toast = toasts.append  # type: ignore[method-assign]
        assert dialog.tsl_row.get_title().startswith("Lista 7, emitida el ")
        dialog.update_tsl()
        assert dialog.tsl_row.get_title() == "Comprobando la lista de confianza…"
        yield from wait_until(lambda: len(toasts) == 1, 10)
        fail.append(True)
        dialog.update_tsl()
        yield from wait_until(lambda: len(toasts) == 2, 10)
        # Offline, the cached list stays in use.
        assert dialog.tsl_row.get_title().startswith("Lista 7")

    drive(app, script)
    assert toasts == [
        "La lista de confianza está al día.",
        "No se pudo actualizar la lista de confianza.",
    ]


def test_without_a_trusted_list(
    readers: FakeReaders, pki: Pki, tsl_pki: TslPki, tmp_path: Path
) -> None:
    app = BerignaApplication(
        status_source=lambda: readers,
        tsl_cache=TslCache(tmp_path, root=tsl_pki.root),
        tsl_download=_download(tsl_pki, pki, [True]),
        unique=False,
    )

    def script(app: BerignaApplication) -> Generator[None, None, None]:
        yield from wait_until(lambda: app.tsl is not None, 10)
        dialog = yield from _open(app)
        assert dialog.tsl_row.get_title() == "No disponible"
        assert len(app.trust_store().entries) == len(TrustStore.load_bundled().entries)

    drive(app, script)


def test_default_cache_lives_in_the_user_data_folder() -> None:
    app = BerignaApplication(unique=False)
    assert app.tsl_cache().directory.parts[-2:] == ("berigna", "tsl")


def test_tsa_credentials(readers: FakeReaders, pki: Pki) -> None:
    """RF-062: the user name and password go to the keyring under the address of the TSA,
    never to GSettings; the TSA of the preferences sends them, and only to that address."""
    credentials = MemoryCredentials()
    app = BerignaApplication(
        status_source=lambda: readers,
        trust_store=lambda: pki.store,
        credentials=credentials,
        online=False,
        unique=False,
    )
    toasts: list[str] = []
    tsa, other = "https://tsa.example/tsp", "https://otra.example/tsp"

    def script(app: BerignaApplication) -> Generator[None, None, None]:
        dialog = yield from _open(app)
        dialog.toast = toasts.append  # type: ignore[method-assign]
        settings = app.settings
        assert settings is not None
        assert not dialog.tsa_user.get_visible()  # no authentication by default
        dialog.save_tsa_credentials()  # no address yet
        dialog.tsa_url.set_text(tsa)
        dialog.tsa_url.emit("apply")
        dialog.tsa_auth.set_selected(1)
        assert settings.get_string("tsa-auth") == "basic"
        assert dialog.tsa_user.get_visible()
        assert dialog.tsa_password.get_visible()
        dialog.tsa_user.set_text("usuario")
        dialog.tsa_password.emit("apply")  # without the password
        dialog.tsa_password.set_text("clave")
        dialog.tsa_password.emit("apply")
        assert credentials.items == {tsa: Credentials("usuario", "clave")}
        assert dialog.tsa_password.get_text() == ""  # it does not stay in the form
        assert app.timestamper().auth == ("usuario", "clave")  # type: ignore[union-attr]
        # Another address: its own credentials (none), never those of the first one.
        dialog.tsa_url.set_text(other)
        dialog.tsa_url.emit("apply")
        assert dialog.tsa_user.get_text() == ""
        assert app.timestamper().auth is None  # type: ignore[union-attr]
        dialog.tsa_url.set_text(tsa)
        dialog.tsa_url.emit("apply")
        assert dialog.tsa_user.get_text() == "usuario"  # the user name, never the password
        dialog.forget_tsa_credentials()
        assert credentials.items == {}
        # A keyring that cannot be used: said when saving; the TSA gets no credentials.
        credentials.fail = True
        dialog.tsa_user.set_text("usuario")
        dialog.tsa_password.set_text("clave")
        dialog.tsa_password.emit("apply")
        assert app.timestamper().auth is None  # type: ignore[union-attr]
        dialog.tsa_auth.set_selected(0)
        assert not dialog.tsa_user.get_visible()
        for key in ("tsa-url", "tsa-auth"):
            settings.reset(key)

    drive(app, script)
    assert toasts == [
        "Primero escribe la dirección de la autoridad de sellado de tiempo.",
        "Escribe el usuario y la contraseña.",
        "Se guardaron el usuario y la contraseña en el llavero de la sesión.",
        "Se borraron el usuario y la contraseña del llavero.",
        "No se pueden guardar el usuario y la contraseña: el llavero de la sesión no está "
        "disponible.",
    ]


def test_user_adds_and_removes_a_root_certificate(app: BerignaApplication, tmp_path: Path) -> None:
    """RF-061: the user sees the certificate and its SHA-256 and confirms before berigna trusts
    it; it is listed apart, flagged in the reports, and can be removed."""
    from cryptography.hazmat.primitives import serialization

    from support.pki import build_pki

    other = build_pki().root
    pem = tmp_path / "otra-ca.pem"
    pem.write_bytes(other.public_bytes(serialization.Encoding.PEM))
    der = tmp_path / "otra-ca.cer"
    der.write_bytes(other.public_bytes(serialization.Encoding.DER))
    known = tmp_path / "conocida.pem"
    known.write_bytes(
        app.trust_store().entries[0].certificate.public_bytes(serialization.Encoding.PEM)
    )
    toasts: list[str] = []

    def script(app: BerignaApplication) -> Generator[None, None, None]:
        dialog = yield from _open(app)
        dialog.toast = toasts.append  # type: ignore[method-assign]
        titles = [row.get_title() for row in dialog._store_rows]

        dialog.offer_anchor(tmp_path / "no-existe.pem")
        dialog.offer_anchor(known)  # the root of the test PKI: already trusted
        assert dialog.anchor_dialog is None

        dialog.offer_anchor(pem)
        assert dialog.anchor_dialog is not None
        body = dialog.anchor_dialog.get_body()
        assert "TEST ECERNEP ROOT" in body
        assert "SHA-256 " in body
        dialog.anchor_dialog.emit("response", "cancel")
        assert not app.trust_store().contains(other)

        dialog.offer_anchor(der)
        assert dialog.anchor_dialog is not None
        dialog.anchor_dialog.emit("response", "trust")
        store = app.trust_store()
        assert store.is_user_anchor(other)
        assert [row.get_title() for row in dialog._store_rows] == [*titles, "Añadidos por ti"]

        sha256 = next(entry.sha256 for entry in store.entries if entry.user_added)
        dialog.remove_anchor(sha256)
        assert not app.trust_store().contains(other)
        assert [row.get_title() for row in dialog._store_rows] == titles
        yield

    drive(app, script)
    assert toasts == [
        "no-existe.pem no es el certificado de una autoridad de certificación.",
        "Ese certificado ya es de confianza.",
        "Certificado añadido.",
        "Ya no se confía en el certificado.",
    ]
    assert not list(app.anchors_dir().glob("*.pem"))


class LockedSettings(Gio.Settings):  # type: ignore[misc]
    """Settings with keys locked by an administrator; the memory backend has no locks."""

    locked: frozenset[str] = frozenset()

    def is_writable(self, name: str) -> bool:
        return name not in self.locked

    def set_string(self, key: str, value: str) -> bool:
        return self.is_writable(key) and super().set_string(key, value)

    def set_boolean(self, key: str, value: bool) -> bool:
        return self.is_writable(key) and super().set_boolean(key, value)


def _open_locked(
    app: BerignaApplication, *keys: str
) -> Generator[None, None, tuple[PreferencesDialog, Gio.Settings]]:
    app.activate()
    yield from wait_until(lambda: app.main_window is not None)
    settings = LockedSettings(schema_id="com.noggalito.Berigna")
    settings.locked = frozenset(keys)
    app.settings = settings
    dialog = yield from _open(app)
    return dialog, settings


def test_options_locked_by_an_administrator_cannot_be_changed(app: BerignaApplication) -> None:
    """The value of the organization is shown and nothing offers to change it, but the test of
    the timestamping authority and the credentials, which are personal, still work."""

    def script(app: BerignaApplication) -> Generator[None, None, None]:
        dialog, _settings = yield from _open_locked(
            app,
            *("default-level", "output-suffix", "output-directory", "history-enabled"),
            *("tsa-url", "network-timeout", "proxy-url", "visible-signature"),
        )
        assert dialog.level.get_model().get_n_items() == 1
        assert dialog.level.get_subtitle() == "Validación a largo plazo (B-LT)"
        assert dialog.level.get_sensitive()  # its help button
        assert dialog.appearance.get_model().get_n_items() == 1
        for row in (dialog.suffix, dialog.tsa_url, dialog.proxy_url):
            assert not row.get_editable()
        assert dialog.folder_reset.get_parent() is None
        assert not dialog.history_enabled.get_sensitive()
        assert not dialog.timeout.get_sensitive()
        assert dialog.tsa_test.is_sensitive()
        # The others stay as always.
        assert dialog.digest.get_model().get_n_items() == 3
        assert dialog.tsa_auth.get_model().get_n_items() == 2
        assert dialog.history_full_path.get_sensitive()

    drive(app, script)


def test_the_full_path_of_the_history_can_be_locked_alone(app: BerignaApplication) -> None:
    def script(app: BerignaApplication) -> Generator[None, None, None]:
        dialog, settings = yield from _open_locked(app, "history-full-path")
        assert not dialog.history_full_path.get_sensitive()
        dialog.history_enabled.set_active(False)
        dialog.history_enabled.set_active(True)
        assert not dialog.history_full_path.get_sensitive()
        settings.reset("history-enabled")

    drive(app, script)


def test_an_appearance_with_one_of_its_two_keys_locked(app: BerignaApplication) -> None:
    """Only the kind is fixed: the signature may still be visible or not, with that kind."""

    def script(app: BerignaApplication) -> Generator[None, None, None]:
        dialog, settings = yield from _open_locked(app, "appearance-kind")
        assert dialog.appearance.get_subtitle() == "No visible"
        dialog.appearance.set_selected(dialog.appearance.get_model().get_n_items() - 1)
        assert settings.get_boolean("visible-signature")
        assert settings.get_string("appearance-kind") == "text"
        assert dialog.appearance.get_subtitle() == "Solo texto"
        dialog.appearance.set_selected(0)
        assert not settings.get_boolean("visible-signature")
        settings.reset("visible-signature")

    drive(app, script)
