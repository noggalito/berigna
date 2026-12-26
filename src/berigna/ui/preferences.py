# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 noggalito
"""Preferences (CU-08; RF-061 to RF-064, RF-080): general, network and trust.

Every value lives in GSettings (`com.noggalito.Berigna`), so an administrator can set defaults
and lock keys for a whole organisation with dconf (configuracion-y-datos §2).
"""

import threading
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import TYPE_CHECKING

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gio, GLib, Gtk  # noqa: E402
from pyhanko.sign.timestamps import TimeStamper  # noqa: E402

from berigna.core.appearance import (  # noqa: E402
    AppearanceKind,
    remove_image,
    store_image,
    stored_image,
)
from berigna.core.errors import AppearanceError, BerignaError, InvalidAnchorError  # noqa: E402
from berigna.core.net.proxy import ProxyMode, valid_proxy_url  # noqa: E402
from berigna.core.net.tsa import sends_credentials_safely  # noqa: E402
from berigna.core.report.explanations import display_name, explain_error  # noqa: E402
from berigna.core.trust import (  # noqa: E402
    TrustedCertificate,
    add_user_anchor,
    read_anchor,
    remove_user_anchor,
)
from berigna.core.trust.cache import TslRefresh  # noqa: E402
from berigna.core.trust.store import MAX_ANCHOR_BYTES  # noqa: E402
from berigna.core.validation.tsa import probe_trusted  # noqa: E402
from berigna.ui import presentation  # noqa: E402
from berigna.ui.credentials import Credentials, KeyringError  # noqa: E402
from berigna.ui.help import HelpTopic, help_button  # noqa: E402
from berigna.ui.i18n import _, catalogue  # noqa: E402
from berigna.ui.signing_form import APPEARANCES, DNI_OPTIONS, LEVEL_ORDER  # noqa: E402
from berigna.ui.widgets import brand_markup, label_factory, named  # noqa: E402

if TYPE_CHECKING:
    from berigna.ui.application import BerignaApplication

# Each language written in its own language (ADR-0015 §6); "system" is translated.
LANGUAGES = (("system", None), ("es_PE", "Español (Perú)"), ("quz_PE", "Runasimi (quechua)"))
DIGESTS = (("sha256", "SHA-256"), ("sha384", "SHA-384"), ("sha512", "SHA-512"))


class PreferencesDialog(Adw.PreferencesDialog):
    def __init__(self, application: "BerignaApplication") -> None:
        super().__init__(search_enabled=False, content_width=720)
        self._app = application
        self.closed = False  # a worker answering late must not touch a closed dialog
        self.connect("closed", lambda _d: setattr(self, "closed", True))
        settings = application.settings
        if settings is None:
            raise RuntimeError("preferences need the settings of the application")
        self._settings: Gio.Settings = settings
        self._general_page = self._general()
        self._network_page = self._network()
        self._trust_page = self._trust()
        self._visible_page = self._visible()
        pages = (self._general_page, self._visible_page, self._network_page, self._trust_page)
        for page in pages:
            self.add(page)

    # -- Helpers -------------------------------------------------------------------------------

    def _locked(self, key: str) -> bool:
        """Whether an administrator fixed ``key`` (a dconf lock): writing it does nothing."""
        return not self._settings.is_writable(key)

    def _mark_locked(self, row: Adw.PreferencesRow) -> None:
        """Say on ``row`` why it cannot be changed; its help and test buttons keep working."""
        icon = Gtk.Image(
            icon_name="changes-prevent-symbolic",
            tooltip_text=_("Set by the administrator of this computer"),
        )
        icon.update_property([Gtk.AccessibleProperty.LABEL], [icon.get_tooltip_text()])
        row.add_suffix(icon)

    def _combo(
        self,
        title: str,
        key: str,
        options: Sequence[tuple[str, str]],
        get: Callable[[], str] | None = None,
        put: Callable[[str], None] | None = None,
        locked: bool | None = None,
    ) -> Adw.ComboRow:
        """A combo row bound to a string or enum key: ``options`` are (value, label) pairs.
        ``get``, ``put`` and ``locked`` replace reading, writing and asking for the lock of the
        key, for a row over two keys. A locked row offers only the value in use."""
        get = get or (lambda: self._settings.get_string(key))
        put = put or (lambda value: self._settings.set_string(key, value))
        locked = self._locked(key) if locked is None else locked
        if locked:  # with a single item, AdwComboRow shows it and does not open a list
            options = [option for option in options if option[0] == get()] or options[:1]
        values = [value for value, _label in options]
        labels = [label for _value, label in options]
        # The chosen value goes under the title, where it has the whole width: on the right it
        # was cut ("Validación a largo plazo (…"), and so were the items of the list. The
        # subtitle is set here, because AdwComboRow (use-subtitle) leaves it empty until the
        # selection first changes.
        row = Adw.ComboRow(
            title=title,
            model=Gtk.StringList.new(labels),
            factory=label_factory(visible=False),
            list_factory=label_factory(visible=True),
            subtitle_lines=0,
        )
        current = get()
        row.set_selected(values.index(current) if current in values else 0)
        row.set_subtitle(labels[row.get_selected()])

        def changed(row: Adw.ComboRow, _param: object) -> None:
            row.set_subtitle(labels[row.get_selected()])
            value = values[row.get_selected()]
            if get() != value:
                put(value)
                if get() != value and get() in values:  # one of two keys is locked
                    row.set_selected(values.index(get()))

        row.connect("notify::selected", changed)
        if locked:
            self._mark_locked(row)
        return row

    def _entry(self, title: str, key: str) -> Adw.EntryRow:
        row = Adw.EntryRow(title=title, show_apply_button=True, use_markup=False)
        row.set_text(self._settings.get_string(key))
        if self._locked(key):
            row.set_editable(False)
            self._mark_locked(row)
        return row

    def toast(self, message: str) -> None:
        self.add_toast(Adw.Toast.new(brand_markup(message)))

    # -- General -------------------------------------------------------------------------------

    def _general(self) -> Adw.PreferencesPage:
        page = Adw.PreferencesPage(title=_("General"), icon_name="preferences-system-symbolic")
        language = Adw.PreferencesGroup(title=_("Language"))
        self.language = self._combo(
            _("Interface Language"),
            "ui-language",
            [(value, label or _("Use the System Language")) for value, label in LANGUAGES],
        )
        language.add(self.language)
        page.add(language)

        signing = Adw.PreferencesGroup(title=_("Signatures"))
        self.level = self._combo(
            _("Default Level"),
            "default-level",
            [(level.value, presentation.level_title(level)) for level in LEVEL_ORDER],
        )
        self.level.add_suffix(help_button(HelpTopic.SIGNATURE_LEVELS))
        self.digest = self._combo(_("Hash Algorithm"), "digest-algorithm", DIGESTS)
        self.digest.add_suffix(help_button(HelpTopic.HASH_ALGORITHM))
        self.suffix = self._entry(_("Suffix of Signed Files"), "output-suffix")
        self.suffix.connect("apply", self._on_suffix)
        self.folder = Adw.ActionRow(title=_("Folder for Signed Files"), use_markup=False)
        choose = named(
            Gtk.Button(
                icon_name="folder-open-symbolic",
                tooltip_text=_("Choose Folder"),
                valign=Gtk.Align.CENTER,
            )
        )
        choose.add_css_class("flat")
        choose.connect("clicked", lambda _b: self._choose_folder())
        self.folder_reset = named(
            Gtk.Button(
                icon_name="edit-clear-symbolic",
                tooltip_text=_("Use the Folder of the Original"),
                valign=Gtk.Align.CENTER,
            )
        )
        self.folder_reset.add_css_class("flat")
        self.folder_reset.connect("clicked", lambda _b: self.set_folder(""))
        if self._locked("output-directory"):
            self._mark_locked(self.folder)
        else:
            self.folder.add_suffix(choose)
            self.folder.add_suffix(self.folder_reset)
        self._show_folder()
        for row in (self.level, self.digest, self.suffix, self.folder):
            signing.add(row)
        page.add(signing)

        history = Adw.PreferencesGroup(
            title=_("History"),
            description=_(
                "A list of the documents you sign and verify, kept only on this computer "
                "(Main Menu → History)."
            ),
        )
        self.history_enabled = Adw.SwitchRow(title=_("Keep a History"))
        self.history_full_path = Adw.SwitchRow(
            title=_("Keep the Full Path of the Files"),
            subtitle=_("Otherwise only their names."),
        )
        for key, row in (
            ("history-enabled", self.history_enabled),
            ("history-full-path", self.history_full_path),
        ):
            self._bind(key, row, "active")
            history.add(row)
        self.history_enabled.connect("notify::active", lambda *_a: self._show_history())
        self._show_history()
        page.add(history)
        return page

    def _bind(self, key: str, row: Adw.PreferencesRow, name: str) -> None:
        flags = Gio.SettingsBindFlags
        self._settings.bind(key, row, name, flags.DEFAULT | flags.NO_SENSITIVITY)
        if self._locked(key):
            row.set_sensitive(False)
            self._mark_locked(row)

    def _show_history(self) -> None:
        """The full path only matters with a history, and may be locked on its own."""
        self.history_full_path.set_sensitive(
            self.history_enabled.get_active() and not self._locked("history-full-path")
        )

    def _on_suffix(self, row: Adw.EntryRow) -> None:
        text = row.get_text().strip()
        if not text or "/" in text:
            row.set_text(self._settings.get_string("output-suffix"))
            self.toast(_("The suffix cannot be empty or contain “/”."))
            return
        self._settings.set_string("output-suffix", text)

    def _show_folder(self) -> None:
        folder = self._settings.get_string("output-directory")
        self.folder.set_subtitle(folder or _("The same folder as the original"))
        self.folder_reset.set_visible(bool(folder))

    def set_folder(self, folder: str) -> None:
        self._settings.set_string("output-directory", folder)
        self._show_folder()

    def _choose_folder(self) -> None:
        dialog = Gtk.FileDialog(title=_("Folder for Signed Files"))

        def chosen(dialog: Gtk.FileDialog, result: Gio.AsyncResult) -> None:
            try:
                folder = dialog.select_folder_finish(result)
            except GLib.Error:  # dismissed by the user
                return
            if folder.get_path():
                self.set_folder(str(folder.get_path()))

        dialog.select_folder(self.get_root(), None, chosen)

    # -- Visible signature (RF-012, RF-092) ------------------------------------------------------

    def _visible(self) -> Adw.PreferencesPage:
        page = Adw.PreferencesPage(title=_("Visible Signature"), icon_name="document-edit-symbolic")
        defaults = Adw.PreferencesGroup(
            title=_("Defaults"),
            description=_(
                "The signed PDF always carries the full DNI in its certificate; "
                "“DNI in the Signature” only changes what is printed."
            ),
        )

        # One list over two keys: "Not visible" is visible-signature off.
        def get_appearance() -> str:
            if not self._settings.get_boolean("visible-signature"):
                return "none"
            return self._settings.get_string("appearance-kind")

        def put_appearance(value: str) -> None:
            self._settings.set_boolean("visible-signature", value != "none")
            if value != "none":
                self._settings.set_string("appearance-kind", value)

        fixed = self._locked("visible-signature") and (
            get_appearance() == "none" or self._locked("appearance-kind")
        )
        self.appearance = self._combo(
            _("Appearance"),
            "appearance-kind",
            [(k.value if k else "none", _(label)) for k, label in APPEARANCES],
            get_appearance,
            put_appearance,
            fixed,
        )
        self.stamp_language = self._combo(
            _("Language of the Signature"),
            "appearance-language",
            [(value, label) for value, label in LANGUAGES if label is not None],
        )
        self.dni = self._combo(
            _("DNI in the Signature"),
            "appearance-dni",
            [(display.value, _(label)) for display, label in DNI_OPTIONS],
        )
        for row in (self.appearance, self.stamp_language, self.dni):
            defaults.add(row)
        page.add(defaults)

        images = Adw.PreferencesGroup(
            title=_("Images"),
            description=brand_markup(
                _("Loaded once and kept by berigna, without the metadata of the original file.")
            ),
        )
        self.image_rows: dict[AppearanceKind, tuple[Adw.ActionRow, Gtk.Button]] = {}
        for kind, title in (
            (AppearanceKind.RUBRIC, _("Handwritten Signature")),
            (AppearanceKind.LOGO, _("Logo")),
        ):
            row = Adw.ActionRow(title=title, use_markup=False)
            choose = named(
                Gtk.Button(
                    icon_name="document-open-symbolic",
                    tooltip_text=_("Choose Image"),
                    valign=Gtk.Align.CENTER,
                )
            )
            choose.add_css_class("flat")
            choose.connect("clicked", lambda _b, k=kind: self._choose_image(k))
            remove = named(
                Gtk.Button(
                    icon_name="edit-clear-symbolic",
                    tooltip_text=_("Remove Image"),
                    valign=Gtk.Align.CENTER,
                )
            )
            remove.add_css_class("flat")
            remove.connect("clicked", lambda _b, k=kind: self.remove_image(k))
            row.add_suffix(choose)
            row.add_suffix(remove)
            self.image_rows[kind] = (row, remove)
            images.add(row)
            self._show_image(kind)
        page.add(images)
        return page

    def _show_image(self, kind: AppearanceKind) -> None:
        row, remove = self.image_rows[kind]
        has = stored_image(self._app.appearance_dir(), kind) is not None
        row.set_subtitle(_("Loaded") if has else _("No image"))
        remove.set_visible(has)

    def set_image(self, kind: AppearanceKind, source: Path) -> None:
        try:
            store_image(self._app.appearance_dir(), kind, source)
        except AppearanceError as exc:
            self.toast(explain_error(exc.code, catalogue()) or "")
        except OSError:
            self.toast(_("{name} could not be saved.").format(name=source.name))
        self._show_image(kind)

    def remove_image(self, kind: AppearanceKind) -> None:
        remove_image(self._app.appearance_dir(), kind)
        self._show_image(kind)

    def _choose_image(self, kind: AppearanceKind) -> None:
        images = Gtk.FileFilter()
        images.set_name(_("Images"))
        for mime in ("image/png", "image/jpeg", "image/svg+xml"):
            images.add_mime_type(mime)
        filters = Gio.ListStore.new(Gtk.FileFilter)
        filters.append(images)
        dialog = Gtk.FileDialog(title=_("Choose Image"), filters=filters, default_filter=images)

        def chosen(dialog: Gtk.FileDialog, result: Gio.AsyncResult) -> None:
            try:
                file = dialog.open_finish(result)
            except GLib.Error:  # dismissed by the user
                return
            if file.get_path():
                self.set_image(kind, Path(file.get_path()))

        dialog.open(self.get_root(), None, chosen)

    # -- Network -------------------------------------------------------------------------------

    def _network(self) -> Adw.PreferencesPage:
        page = Adw.PreferencesPage(title=_("Network"), icon_name="network-server-symbolic")
        tsa = Adw.PreferencesGroup(
            header_suffix=help_button(HelpTopic.TIMESTAMPING_AUTHORITY),
            title=_("Timestamping Authority"),
            description=_(
                "Needed for the levels with a timestamp. Use a timestamping authority "
                "accredited by INDECOPI."
            ),
        )
        self.tsa_url = self._entry(_("Address of the Timestamping Authority"), "tsa-url")
        self.tsa_url.connect("apply", self._on_tsa_url)
        self.tsa_test = Gtk.Button(label=_("_Test"), use_underline=True, valign=Gtk.Align.CENTER)
        self.tsa_test.connect("clicked", lambda _b: self.test_tsa())
        self.tsa_url.add_suffix(self.tsa_test)
        tsa.add(self.tsa_url)
        # RF-062: a TSA with a user name and password (DP-02: each user brings the TSA they
        # contracted). Both go to the keyring under the address, never to GSettings.
        self.tsa_auth = self._combo(
            _("Authentication"),
            "tsa-auth",
            [("none", _("None")), ("basic", _("User Name and Password"))],
        )
        self.tsa_user = Adw.EntryRow(title=_("User Name"), use_markup=False)
        self.tsa_password = Adw.PasswordEntryRow(title=_("Password"), show_apply_button=True)
        self.tsa_password.connect("apply", lambda _r: self.save_tsa_credentials())
        self.tsa_forget = Gtk.Button(
            icon_name="user-trash-symbolic",
            tooltip_text=_("Forget the User Name and Password"),
            valign=Gtk.Align.CENTER,
        )
        self.tsa_forget.connect("clicked", lambda _b: self.forget_tsa_credentials())
        self.tsa_password.add_suffix(self.tsa_forget)
        self.tsa_auth.connect("notify::selected", lambda *_a: self._show_tsa_auth())
        for row in (self.tsa_auth, self.tsa_user, self.tsa_password):
            tsa.add(row)
        self._show_tsa_auth()
        page.add(tsa)

        connection = Adw.PreferencesGroup(title=_("Connection"))
        self.timeout = Adw.SpinRow.new_with_range(1, 300, 1)
        self.timeout.set_title(_("Network Timeout"))
        self.timeout.set_subtitle(_("Seconds to wait for each answer"))
        self.timeout.add_suffix(help_button(HelpTopic.NETWORK_TIMEOUT))
        self._bind("network-timeout", self.timeout, "value")
        self.proxy = self._combo(
            _("Proxy"),
            "proxy-mode",
            [
                (ProxyMode.SYSTEM.value, _("The Proxy of the System")),
                (ProxyMode.MANUAL.value, _("Manual")),
                (ProxyMode.NONE.value, _("No Proxy")),
            ],
        )
        self.proxy.add_suffix(help_button(HelpTopic.PROXY))
        self.proxy_url = self._entry(_("Proxy Address"), "proxy-url")
        self.proxy_url.connect("apply", self._on_proxy_url)
        self.proxy.connect("notify::selected", lambda *_a: self._show_proxy())
        self._show_proxy()
        for row in (self.timeout, self.proxy, self.proxy_url):
            connection.add(row)
        page.add(connection)
        return page

    def _on_tsa_url(self, row: Adw.EntryRow) -> None:
        url = row.get_text().strip()
        if url and not url.startswith(("http://", "https://")):
            row.set_text(self._settings.get_string("tsa-url"))
            self.toast(_("The address must start with http:// or https://."))
            return
        self._settings.set_string("tsa-url", url)
        self.tsa_user.set_text("")  # the credentials belong to an address: those of the new one
        self._show_tsa_auth()

    def _show_tsa_auth(self) -> None:
        """The user name and password only with that authentication; the user name stored
        for the address, if any, is shown (never the password)."""
        basic = self._settings.get_string("tsa-auth") == "basic"
        self.tsa_user.set_visible(basic)
        self.tsa_password.set_visible(basic)
        url = self._settings.get_string("tsa-url")
        if basic and url and not self.tsa_user.get_text():
            try:
                found = self._app.credentials.lookup(url)
            except KeyringError:
                found = None  # said when saving, which is when it matters
            if found is not None:
                self.tsa_user.set_text(found.username)

    def save_tsa_credentials(self) -> None:
        """Store the user name and password for the configured address (RF-062)."""
        url = self._settings.get_string("tsa-url")
        username = self.tsa_user.get_text().strip()
        password = self.tsa_password.get_text()
        if not url:
            self.toast(_("Enter the address of the timestamping authority first."))
            return
        if not sends_credentials_safely(url):  # they would travel in clear (AM-20)
            self.toast(explain_error("ERR-318", catalogue()) or "")
            return
        if not username or not password:
            self.toast(_("Enter the user name and the password."))
            return
        try:
            self._app.credentials.store(url, Credentials(username, password))
        except KeyringError:
            self.toast(
                _(
                    "The user name and password cannot be saved: the keyring of the session "
                    "is not available."
                )
            )
            return
        finally:
            self.tsa_password.set_text("")  # the password does not stay in the form
        self.toast(_("The user name and password were saved in the keyring of the session."))

    def forget_tsa_credentials(self) -> None:
        url = self._settings.get_string("tsa-url")
        try:
            if url:
                self._app.credentials.clear(url)
        except KeyringError:
            self.toast(
                _(
                    "The user name and password cannot be removed: the keyring of the session "
                    "is not available."
                )
            )
            return
        self.tsa_user.set_text("")
        self.tsa_password.set_text("")
        self.toast(_("The user name and password were removed from the keyring."))

    def test_tsa(self) -> None:
        """Ask the configured TSA for a time-stamp (RF-062, "Test")."""
        configured = self._app.timestamper()
        if configured is None:
            self.toast(_("There is no timestamping authority configured."))
            return
        stamper: TimeStamper = configured
        self.tsa_test.set_sensitive(False)

        def work() -> None:
            try:
                probe_trusted(stamper, self._app.trust_store(), online=self._app.online)  # R-DES-20
                message = _("The timestamping authority answered and is trusted.")
            except BerignaError as exc:
                message = explain_error(exc.code, catalogue()) or ""

            def done() -> bool:
                if not self.closed:
                    self.tsa_test.set_sensitive(True)
                    self.toast(message)
                return GLib.SOURCE_REMOVE

            GLib.idle_add(done)

        threading.Thread(target=work, name="berigna-tsa-test", daemon=True).start()

    def _show_proxy(self) -> None:
        manual = self._settings.get_string("proxy-mode") == ProxyMode.MANUAL.value
        self.proxy_url.set_sensitive(manual)

    def _on_proxy_url(self, row: Adw.EntryRow) -> None:
        url = row.get_text().strip()
        if not valid_proxy_url(url):
            row.set_text(self._settings.get_string("proxy-url"))
            self.toast(_("The proxy address must start with http:// or https://."))
            return
        self._settings.set_string("proxy-url", url)

    # -- Trust ---------------------------------------------------------------------------------

    def _trust(self) -> Adw.PreferencesPage:
        page = Adw.PreferencesPage(title=_("Trust"), icon_name="security-high-symbolic")
        tsl = Adw.PreferencesGroup(
            header_suffix=help_button(HelpTopic.TRUSTED_LIST),
            title=_("INDECOPI Trusted List"),
            description=brand_markup(
                _(
                    "berigna adds the certification authorities accredited by INDECOPI to its "
                    "own root certificates. The list is checked once a day."
                )
            ),
        )
        self.tsl_row = Adw.ActionRow(subtitle_lines=0)
        self.tsl_update = Gtk.Button(
            label=_("_Update Now"), use_underline=True, valign=Gtk.Align.CENTER
        )
        self.tsl_update.connect("clicked", lambda _b: self.update_tsl())
        self.tsl_row.add_suffix(self.tsl_update)
        tsl.add(self.tsl_row)
        self.show_tsl(self._app.tsl)
        page.add(tsl)

        self.add_anchor = Gtk.Button(
            label=_("_Add…"),
            use_underline=True,
            tooltip_text=_("Add a Root Certificate"),
            valign=Gtk.Align.CENTER,
        )
        self.add_anchor.add_css_class("flat")
        self.add_anchor.connect("clicked", lambda _b: self._choose_anchor())
        self.store_group = Adw.PreferencesGroup(
            title=_("Trusted Certificates"),
            description=_(
                "The root and intermediate certificates against which signatures are checked. "
                "Compare the SHA-256 with the official source if in doubt."
            ),
            header_suffix=self.add_anchor,
        )
        self._store_rows: list[Adw.ExpanderRow] = []
        self.anchor_dialog: Adw.AlertDialog | None = None
        self.show_store()
        page.add(self.store_group)
        return page

    def show_store(self) -> None:
        """One expandable row per origin, with every certificate in it (RF-060)."""
        for row in self._store_rows:
            self.store_group.remove(row)
        self._store_rows = []
        for title, certificates in presentation.trust_store_view(self._app.trust_store()):
            expander = Adw.ExpanderRow(title=brand_markup(title), subtitle=str(len(certificates)))
            for name, details, sha256 in certificates:
                row = Adw.ActionRow(
                    title=name, subtitle=details, subtitle_lines=0, use_markup=False
                )
                row.set_subtitle_selectable(True)
                if title == _("Added by you"):
                    remove = named(
                        Gtk.Button(
                            icon_name="user-trash-symbolic",
                            tooltip_text=_("Stop Trusting This Certificate"),
                            valign=Gtk.Align.CENTER,
                        )
                    )
                    remove.add_css_class("flat")
                    remove.connect("clicked", lambda _b, h=sha256: self.remove_anchor(h))
                    row.add_suffix(remove)
                expander.add_row(row)
            self.store_group.add(expander)
            self._store_rows.append(expander)

    def _choose_anchor(self) -> None:
        certificates = Gtk.FileFilter()
        certificates.set_name(_("Certificates"))
        for pattern in ("*.pem", "*.crt", "*.cer", "*.der"):
            certificates.add_suffix(pattern[2:])
        for mime in ("application/x-x509-ca-cert", "application/pkix-cert"):
            certificates.add_mime_type(mime)
        filters = Gio.ListStore.new(Gtk.FileFilter)
        filters.append(certificates)
        dialog = Gtk.FileDialog(
            title=_("Add a Root Certificate"), filters=filters, default_filter=certificates
        )

        def chosen(dialog: Gtk.FileDialog, result: Gio.AsyncResult) -> None:
            try:
                file = dialog.open_finish(result)
            except GLib.Error:  # dismissed by the user
                return
            if file.get_path():
                self.offer_anchor(Path(file.get_path()))

        dialog.open(self.get_root(), None, chosen)

    def offer_anchor(self, source: Path) -> None:
        """Show the certificate in ``source`` and ask before trusting it (RF-061, AM-08): the
        user sees what it is and its SHA-256, and that reports will say it was added."""
        try:
            with source.open("rb") as handle:
                certificate = read_anchor(handle.read(MAX_ANCHOR_BYTES + 1))
        except (InvalidAnchorError, OSError):
            self.toast(
                _("{name} is not the certificate of a certification authority.").format(
                    name=source.name
                )
            )
            return
        if self._app.trust_store().contains(certificate):
            self.toast(_("That certificate is already trusted."))
            return
        entry = TrustedCertificate(certificate, "root", "usuario", user_added=True)
        dialog = Adw.AlertDialog(
            heading=_("Trust This Certificate?"),
            body=_(
                "Signatures that depend on it will be shown as valid. Add it only if you "
                "compared its SHA-256 with the official source of the authority. Verification "
                "results and reports will say that a certificate you added was used."
            )
            + "\n\n"
            + display_name(certificate.subject)
            + "\n"
            + presentation.certificate_details(entry),
        )
        dialog.add_response("cancel", _("_Cancel"))
        dialog.add_response("trust", _("_Trust"))
        dialog.set_response_appearance("trust", Adw.ResponseAppearance.DESTRUCTIVE)
        dialog.set_default_response("cancel")
        dialog.set_close_response("cancel")

        def answered(_dialog: Adw.AlertDialog, response: str) -> None:
            self.anchor_dialog = None
            if response == "trust":
                self.trust_anchor(entry)

        dialog.connect("response", answered)
        self.anchor_dialog = dialog
        dialog.present(self)

    def trust_anchor(self, entry: TrustedCertificate) -> None:
        try:
            add_user_anchor(self._app.anchors_dir(), entry.certificate)
        except OSError:
            self.toast(_("The certificate could not be saved."))
            return
        self.show_store()
        self.toast(_("Certificate added."))

    def remove_anchor(self, sha256: str) -> None:
        try:
            remove_user_anchor(self._app.anchors_dir(), sha256)
        except OSError:
            self.toast(_("The certificate could not be removed."))
            return
        self.show_store()
        self.toast(_("The certificate is no longer trusted."))

    def show_tsl(self, result: TslRefresh | None) -> None:
        title, subtitle = presentation.tsl_status(result)
        self.tsl_row.set_title(brand_markup(title))
        self.tsl_row.set_subtitle(brand_markup(subtitle))

    def update_tsl(self) -> None:
        self.tsl_update.set_sensitive(False)
        self.show_tsl(None)

        def done(result: TslRefresh) -> None:
            if self.closed:
                return
            self.tsl_update.set_sensitive(True)
            self.show_tsl(result)
            self.show_store()
            if result.error is not None:
                self.toast(_("The trusted list could not be updated."))
            elif result.downloaded:
                self.toast(_("The trusted list is up to date."))

        self._app.refresh_tsl(force=True, on_done=done)
