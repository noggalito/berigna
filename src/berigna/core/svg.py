# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 noggalito
"""An SVG drawing as a PNG picture, for the visible signature (RF-012, ADR-0024).

librsvg, the library GTK already uses for its icons, draws it. The file comes from the user but
may have been made by anyone, so it is drawn once, with limits, and never kept: librsvg runs no
scripts, and without a base address it loads no other file and nothing from the network.
"""

import io
import threading

from berigna.core.errors import AppearanceError

MAX_SVG_BYTES = 1024 * 1024  # text: a traced signature takes a few kB
# Seconds of drawing: a small file can ask for minutes of filters. librsvg looks at it between
# one filter and the next, so a single slow one may exceed it (ADR-0024).
TIME_LIMIT = 5.0


def is_svg(start: bytes) -> bool:
    """Whether a file that begins with ``start`` is XML; no other accepted image begins so. A
    compressed SVG (.svgz) is not: its real size would only be known after expanding it."""
    return start.removeprefix(b"\xef\xbb\xbf").lstrip().startswith(b"<")


def draw_svg(data: bytes, side: int) -> bytes:
    """The PNG of the drawing in ``data``, with ``side`` pixels on its longest side and a
    transparent background."""
    if len(data) > MAX_SVG_BYTES:
        raise AppearanceError(f"the SVG is larger than {MAX_SVG_BYTES} bytes")
    import cairo
    import gi

    gi.require_version("Rsvg", "2.0")
    from gi.repository import Gio, GLib, Rsvg

    cancel = Gio.Cancellable()
    timer = threading.Timer(TIME_LIMIT, cancel.cancel)
    try:
        handle = Rsvg.Handle.new_from_data(data)
        width, height = _size(handle)
        scale = side / max(width, height)
        area = Rsvg.Rectangle()
        area.x = area.y = 0
        area.width = max(1, round(width * scale))
        area.height = max(1, round(height * scale))
        surface = cairo.ImageSurface(cairo.Format.ARGB32, int(area.width), int(area.height))
        handle.set_cancellable_for_rendering(cancel)
        timer.start()
        handle.render_document(cairo.Context(surface), area)
    except (GLib.Error, cairo.Error) as exc:
        if cancel.is_cancelled():
            raise AppearanceError("the SVG takes too long to draw") from exc
        raise AppearanceError(f"cannot read the SVG: {exc}") from exc
    finally:
        timer.cancel()
    surface.flush()
    if not any(surface.get_data()):
        raise AppearanceError("the SVG draws nothing")
    out = io.BytesIO()
    surface.write_to_png(out)
    return out.getvalue()


def _size(handle: object) -> tuple[float, float]:
    """The proportions of the drawing: its size or, if it has none, that of its viewBox."""
    known, width, height = handle.get_intrinsic_size_in_pixels()  # type: ignore[attr-defined]
    if not known:
        *_rest, has_viewbox, viewbox = handle.get_intrinsic_dimensions()  # type: ignore[attr-defined]
        width, height = (viewbox.width, viewbox.height) if has_viewbox else (0, 0)
    if width <= 0 or height <= 0:
        raise AppearanceError("the SVG has no size")
    return width, height
