# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 noggalito
"""Content of a PDF that may make it show or do something other than what the preview shows
(AM-03, CS-03 of BRG-SEG-001).

berigna signs the bytes it previews (RF-018), but a PDF can still look different in another
viewer, or act on its own when it is opened: JavaScript, actions that run when the document
or a page is opened, optional content (layers a viewer may hide), attached files and XFA
forms. None of it is removed or blocked: the user is told before signing, and decides.

Only the places where a viewer acts on them are read: the catalogue (``/Names``,
``/OpenAction``, ``/AA``, ``/OCProperties``, ``/AcroForm``), the pages (``/AA``) and their
annotations (``/A``, ``/AA``, file attachments). A structure that cannot be read is not an
error here: opening the document already said whether the PDF is readable.
"""

import enum

from pyhanko.pdf_utils import generic
from pyhanko.pdf_utils.misc import PdfError
from pyhanko.pdf_utils.reader import PdfFileReader

from berigna.core.errors import UNREADABLE_DATA
from berigna.core.pdf_reading import pdf_reader

_UNREADABLE: tuple[type[Exception], ...] = (PdfError, AssertionError, *UNREADABLE_DATA)
_MAX_PAGES = 10_000  # beyond this, the remaining pages are not looked at
_MAX_DEPTH = 32  # of the page tree, and of chained actions (/Next)
# Actions that only move within the document: an /OpenAction of this kind is harmless.
_NAVIGATION = frozenset({"/GoTo"})


class ActiveContent(enum.Enum):
    JAVASCRIPT = "javascript"
    AUTOMATIC_ACTIONS = "automatic-actions"  # run on opening the document or a page
    OPTIONAL_CONTENT = "optional-content"  # layers a viewer may show or hide
    ATTACHMENTS = "attachments"
    XFA = "xfa"  # a form whose look comes from XML, not from the PDF pages


def _get(container: object, key: str) -> object | None:
    if not isinstance(container, generic.DictionaryObject):
        return None
    try:
        value: object = container[key]  # dereferences an indirect object
    except KeyError:
        return None
    return value


def _deref(item: object) -> object:
    """An element of an array as it is: iterating an array does not dereference it."""
    if isinstance(item, generic.IndirectObject):
        return item.get_object()  # type: ignore[no-untyped-call]
    return item


def _has_javascript(action: object, depth: int = 0) -> bool:
    """Whether an action, or one chained after it with /Next, is JavaScript."""
    if depth > _MAX_DEPTH:
        return False
    if isinstance(action, generic.ArrayObject):
        return any(_has_javascript(item, depth + 1) for item in action)
    if not isinstance(action, generic.DictionaryObject):
        return False
    if _get(action, "/S") == "/JavaScript" or _get(action, "/JS") is not None:
        return True
    return _has_javascript(_get(action, "/Next"), depth + 1)


def _triggers_javascript(triggers: object) -> bool:
    """Whether a dictionary of additional actions (/AA) runs JavaScript on any event."""
    if not isinstance(triggers, generic.DictionaryObject):
        return False
    return any(_has_javascript(_get(triggers, key)) for key in triggers)


def _is_automatic(action: object) -> bool:
    """An /OpenAction that does more than show a place of the document."""
    if action is None or isinstance(action, generic.ArrayObject):
        return False  # a destination: [page /Fit] and the like
    return _get(action, "/S") not in _NAVIGATION or _get(action, "/Next") is not None


def _pages(reader: PdfFileReader) -> list[generic.DictionaryObject]:
    pages: list[generic.DictionaryObject] = []
    seen: set[int] = set()

    def walk(node: object, depth: int) -> None:
        if depth > _MAX_DEPTH or len(pages) >= _MAX_PAGES:
            return
        if not isinstance(node, generic.DictionaryObject) or id(node) in seen:
            return
        seen.add(id(node))
        kids = _get(node, "/Kids")
        if isinstance(kids, generic.ArrayObject):
            for kid in kids:
                walk(_deref(kid), depth + 1)
        else:
            pages.append(node)

    walk(_get(reader.root, "/Pages"), 0)
    return pages


def _name_tree(names: object, key: str) -> bool:
    tree = _get(names, key)
    return isinstance(tree, generic.DictionaryObject) and (
        _get(tree, "/Names") is not None or _get(tree, "/Kids") is not None
    )


def active_content_in(data: bytes) -> tuple[ActiveContent, ...]:
    """:func:`find_active_content` of the PDF ``data``; nothing for one that cannot be read,
    which signing refuses anyway."""
    try:
        reader = pdf_reader(data)
    except _UNREADABLE:
        return ()
    return find_active_content(reader)


def find_active_content(reader: PdfFileReader) -> tuple[ActiveContent, ...]:
    """What of :class:`ActiveContent` the PDF of ``reader`` has, in the order of the enum."""
    found: set[ActiveContent] = set()
    try:
        root = reader.root
        names = _get(root, "/Names")
        if _name_tree(names, "/JavaScript"):
            found.add(ActiveContent.JAVASCRIPT)
        if _name_tree(names, "/EmbeddedFiles"):
            found.add(ActiveContent.ATTACHMENTS)
        opening = _get(root, "/OpenAction")
        if _has_javascript(opening) or _triggers_javascript(_get(root, "/AA")):
            found.add(ActiveContent.JAVASCRIPT)
        if _is_automatic(opening) or _get(root, "/AA") is not None:
            found.add(ActiveContent.AUTOMATIC_ACTIONS)
        if _get(root, "/OCProperties") is not None:
            found.add(ActiveContent.OPTIONAL_CONTENT)
        form = _get(root, "/AcroForm")
        if _get(form, "/XFA") is not None:
            found.add(ActiveContent.XFA)
        fields = _get(form, "/Fields")
        for field in fields if isinstance(fields, generic.ArrayObject) else ():
            if _triggers_javascript(_get(_deref(field), "/AA")):
                found.add(ActiveContent.JAVASCRIPT)
        for page in _pages(reader):
            page_actions = _get(page, "/AA")
            if page_actions is not None:
                found.add(ActiveContent.AUTOMATIC_ACTIONS)
                if _triggers_javascript(page_actions):
                    found.add(ActiveContent.JAVASCRIPT)
            annotations = _get(page, "/Annots")
            for annotation in annotations if isinstance(annotations, generic.ArrayObject) else ():
                annotation = _deref(annotation)
                if _get(annotation, "/Subtype") == "/FileAttachment":
                    found.add(ActiveContent.ATTACHMENTS)
                if _has_javascript(_get(annotation, "/A")) or _triggers_javascript(
                    _get(annotation, "/AA")
                ):
                    found.add(ActiveContent.JAVASCRIPT)
    except _UNREADABLE:
        pass  # what was found so far still counts
    return tuple(kind for kind in ActiveContent if kind in found)
