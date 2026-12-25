"""
Cryptid - look and feel of the window: theme, icons and widgets.

Only presentation. Nothing here encrypts, reads files or keeps passwords: the window tells these widgets
what to show and listens to their signals. Everything is drawn in code, so there are no image files to ship.
"""

from __future__ import annotations

import html
import re
import time
import unicodedata
from contextlib import contextmanager
from dataclasses import dataclass
from functools import lru_cache

from PySide6.QtCore import (
    QAbstractAnimation, QByteArray, QEasingCurve, QEvent, QObject, QPointF, QRect, QRectF, QSize, Qt,
    QVariantAnimation, Signal,
)
from PySide6.QtGui import (
    QAccessible, QAccessibleEvent, QColor, QFont, QFontDatabase, QFontMetrics, QGuiApplication, QIcon, QPainter,
    QPainterPath, QPalette, QPen, QPixmap, QPolygonF,
)
from PySide6.QtSvg import QSvgRenderer
from PySide6.QtWidgets import (
    QAbstractItemView, QApplication, QBoxLayout, QCheckBox, QComboBox, QDialog, QFileDialog, QFrame, QHBoxLayout,
    QLabel, QLineEdit, QListWidget, QListWidgetItem, QProgressBar, QPushButton, QRadioButton, QScrollArea, QSizePolicy,
    QSlider, QSpinBox, QStackedLayout, QStyle, QStyleOptionComboBox, QToolButton, QVBoxLayout, QWidget,
)

from cryptid_core import quoted

# -- Colours -------------------------------------------------------------------
# Steel and brass: a vault, not a dashboard. The accent changes with the mode.


@dataclass(frozen=True)
class Tokens:
    """One colour set. Every text colour keeps at least 4.5:1 on every surface it is used on."""
    name: str
    bg: str          # the window
    panel: str       # cards and lists
    field: str       # inputs and buttons
    raised: str      # hover, tracks
    line: str        # borders and dividers
    text: str
    muted: str       # secondary text
    disabled: str    # text of controls that cannot be used
    ok: str
    warn: str
    err: str


@dataclass(frozen=True)
class Accent:
    fill: str        # solid areas: main button, selected segment
    on_fill: str     # text and icons on top of `fill`
    ink: str         # text and small icons on the normal surfaces (4.5:1)
    mark: str        # drawings, borders and progress bars on the normal surfaces (3:1)


DARK = Tokens("dark", bg="#1a2230", panel="#202a3a", field="#2a3649", raised="#313f55", line="#3b4a62",
              text="#e8edf5", muted="#a5b3c7", disabled="#75849b", ok="#74d3a0", warn="#efb35f", err="#f79a90")
LIGHT = Tokens("light", bg="#e9edf2", panel="#f8fafc", field="#ffffff", raised="#dfe5ec", line="#c2ccd8",
               text="#1a2230", muted="#4a596e", disabled="#8290a3", ok="#17653f", warn="#7d4c04", err="#a92c24")

ACCENTS = {
    "dark": {"encrypt": Accent("#e0ae45", "#1a2230", "#e8b957", "#e0ae45"),
             "decrypt": Accent("#4cc3b4", "#1a2230", "#5fd0c1", "#4cc3b4"),
             "verify": Accent("#7fa6e8", "#1a2230", "#9abaf0", "#7fa6e8")},
    "light": {"encrypt": Accent("#dda83c", "#1a2230", "#745006", "#a8780c"),
              "decrypt": Accent("#46b6a8", "#1a2230", "#0c6156", "#1b8a7c"),
              "verify": Accent("#82a8ea", "#1a2230", "#2a539c", "#4a78c8")},
}

# Type scale in pixels: small print, body, section titles, empty-state titles, window title.
SMALL, BODY, SECTION, LARGE, TITLE = 12, 13, 14, 18, 22
RADIUS = 10
FONT_FAMILIES = ("Segoe UI Variable Text", "Segoe UI", "Inter", "Noto Sans", "Cantarell", "Ubuntu",
                 "Helvetica Neue", "DejaVu Sans", "Arial")
MONO_FAMILIES = ("Cascadia Mono", "Consolas", "JetBrains Mono", "Noto Sans Mono", "DejaVu Sans Mono", "Courier New")


def mix(a: str, b: str, amount: float) -> str:
    """The colour `amount` of the way from a to b."""
    ca, cb = QColor(a), QColor(b)
    return "#" + "".join(f"{round(x + (y - x) * amount):02x}" for x, y in
                         ((ca.red(), cb.red()), (ca.green(), cb.green()), (ca.blue(), cb.blue())))


class Theme(QObject):
    """The current colours. Widgets read them when they paint and listen to `changed`."""
    changed = Signal()

    def __init__(self):
        super().__init__()
        self.scheme = "dark"         # what was asked for: system, dark or light
        self.mode = "encrypt"
        self.t = DARK
        self.accent = ACCENTS["dark"]["encrypt"]
        self._app = None

    def install(self, app: QApplication, scheme: str = "dark", mode: str = "encrypt"):
        """Style the whole application, before creating windows. Doing it again only changes scheme and mode."""
        if self._app is app:
            self.set_mode(mode)
            self.set_scheme(scheme)
            return
        self._app = app
        app.setStyle("Fusion")       # the native styles ignore parts of the style sheet
        self.mode = mode if mode in ACCENTS["dark"] else "encrypt"
        self.set_scheme(scheme)
        app.styleHints().colorSchemeChanged.connect(self._system_changed)
        app.aboutToQuit.connect(_icon.cache_clear)      # pixmaps must not outlive the application

    def set_scheme(self, scheme: str):
        """"system" follows the computer's setting; "dark" and "light" force one."""
        self.scheme = scheme if scheme in ("system", "dark", "light") else "dark"
        hints = QGuiApplication.styleHints()
        if self._app is not None and hasattr(hints, "setColorScheme"):    # Qt 6.8+: the title bar follows too
            hints.setColorScheme({"dark": Qt.ColorScheme.Dark, "light": Qt.ColorScheme.Light}.get(
                self.scheme, Qt.ColorScheme.Unknown))
        self._refresh()

    def set_mode(self, mode: str):
        """Accent of the mode: encrypt, decrypt or verify."""
        if mode in ACCENTS["dark"] and mode != self.mode:
            self.mode = mode
            self._refresh()

    def is_dark(self) -> bool:
        return self.t is DARK

    def tint(self, color: str = "", amount: float = 0.0) -> str:
        """A surface lightly coloured with `color` (the accent by default)."""
        return mix(self.t.panel, color or self.accent.fill, amount or (0.09 if self.is_dark() else 0.16))

    def state_color(self, state: str) -> str:
        t = self.t
        return {"running": self.accent.ink, "ok": t.ok, "success": t.ok, "strong": t.ok, "good": t.ok,
                "error": t.err, "weak": t.err, "partial": t.warn, "warning": t.warn}.get(state, t.muted)

    def _system_changed(self, *_):
        if self.scheme == "system":
            self._refresh()

    def _refresh(self):
        if self.scheme == "system":
            light = QGuiApplication.styleHints().colorScheme() == Qt.ColorScheme.Light
        else:
            light = self.scheme == "light"
        self.t = LIGHT if light else DARK
        self.accent = ACCENTS[self.t.name][self.mode]
        if self._app is not None:
            self._app.setPalette(build_palette(self.t, self.accent))
            self._app.setStyleSheet(build_qss(self.t, self.accent))
        self.changed.emit()


theme = Theme()


@lru_cache(maxsize=4)
def _family(candidates: tuple[str, ...]) -> tuple[str, ...]:
    """The installed ones only: asking Qt for a missing family makes it scan every font."""
    installed = set(QFontDatabase.families())
    return tuple(f for f in candidates if f in installed)


def ui_font(px: int = BODY, weight: QFont.Weight = QFont.Weight.Normal, mono: bool = False) -> QFont:
    font = QFont(QApplication.font())
    families = _family(MONO_FAMILIES if mono else FONT_FAMILIES)
    if mono:                    # for when none of them is installed
        font.setStyleHint(QFont.StyleHint.Monospace)
    if families:
        font.setFamilies(list(families))
    font.setPixelSize(px)
    font.setWeight(weight)
    return font


def build_palette(t: Tokens, accent: Accent) -> QPalette:
    pal = QPalette()
    role = QPalette.ColorRole
    for r, col in ((role.Window, t.bg), (role.WindowText, t.text), (role.Base, t.field), (role.AlternateBase, t.panel),
                   (role.Text, t.text), (role.Button, t.field), (role.ButtonText, t.text), (role.ToolTipBase, t.panel),
                   (role.ToolTipText, t.text), (role.Highlight, accent.fill), (role.HighlightedText, accent.on_fill),
                   (role.PlaceholderText, t.muted), (role.Link, accent.ink)):
        pal.setColor(r, QColor(col))
    for r in (role.WindowText, role.Text, role.ButtonText):
        pal.setColor(QPalette.ColorGroup.Disabled, r, QColor(t.disabled))
    return pal


def build_qss(t: Tokens, accent: Accent) -> str:
    """Style sheet of the application. Names in use: root, title, muted, small, section, primary, danger, ghost."""
    def family(candidates, generic):
        return ", ".join([f'"{f}"' for f in _family(candidates)] + [generic])
    a = accent
    hover_fill = mix(a.fill, "#ffffff", 0.14)
    down_fill = mix(a.fill, "#000000", 0.10)
    err_tint = mix(t.panel, t.err, 0.14)
    states = "\n".join(f'QLabel#small[state="{s}"], QLabel#muted[state="{s}"] {{ color: {c}; }}' for s, c in
                       {"running": a.ink, "ok": t.ok, "strong": t.ok, "good": t.ok, "error": t.err, "weak": t.err,
                        "partial": t.warn, "warning": t.warn}.items())
    return f"""
* {{ font-family: {family(FONT_FAMILIES, "sans-serif")}; font-size: {BODY}px; color: {t.text}; }}
*:disabled {{ color: {t.disabled}; }}
QWidget#root, QDialog {{ background: {t.bg}; }}
QLabel {{ background: transparent; }}
QLabel#title {{ font-size: {TITLE}px; font-weight: 600; }}
QLabel#large {{ font-size: {LARGE}px; font-weight: 600; }}
QLabel#section {{ font-size: {SECTION}px; font-weight: 600; }}
QLabel#strong {{ font-weight: 600; }}
QLabel#muted {{ color: {t.muted}; }}
QLabel#small {{ color: {t.muted}; font-size: {SMALL}px; }}
QLabel#muted:disabled, QLabel#small:disabled {{ color: {t.disabled}; }}
{states}
QFrame#card {{ background: {t.panel}; border: 1px solid {t.line}; border-radius: {RADIUS + 2}px; }}
QPushButton {{ background: {t.field}; border: 1px solid {t.line}; border-radius: 8px; padding: 7px 14px; }}
QPushButton:hover {{ background: {t.raised}; border-color: {t.muted}; }}
QPushButton:pressed {{ background: {t.line}; }}
QPushButton:disabled {{ background: transparent; border-color: {t.line}; }}
QPushButton#primary {{ background: {a.fill}; color: {a.on_fill}; border: 1px solid {a.fill};
                       font-size: 15px; font-weight: 600; padding: 12px; }}
QPushButton#primary:hover {{ background: {hover_fill}; border-color: {hover_fill}; }}
QPushButton#primary:pressed {{ background: {down_fill}; border-color: {down_fill}; }}
QPushButton#primary:disabled {{ background: {t.raised}; border-color: {t.raised}; color: {t.muted}; }}
QPushButton#danger {{ background: transparent; color: {t.err}; border: 1px solid {t.err};
                      font-size: 15px; font-weight: 600; padding: 12px; }}
QPushButton#danger:hover {{ background: {err_tint}; }}
QPushButton#danger:disabled {{ color: {t.muted}; border-color: {t.line}; }}
QPushButton#ghost {{ background: transparent; border: 1px solid transparent; color: {t.muted}; padding: 6px 10px; }}
QPushButton#ghost:hover, QPushButton#ghost:checked {{ background: {t.raised}; color: {t.text}; }}
QPushButton#ghost:disabled {{ color: {t.disabled}; }}
QToolButton {{ background: transparent; border: none; border-radius: 7px; }}
QToolButton:hover, QToolButton:checked {{ background: {t.raised}; }}
QToolButton:pressed {{ background: {t.line}; }}
QToolButton::menu-indicator {{ image: none; width: 0; }}
QLineEdit, QComboBox, QSpinBox {{ background: {t.field}; border: 1px solid {t.line}; border-radius: 8px;
                                  padding: 6px 10px; min-height: 22px;
                                  placeholder-text-color: {t.muted};
                                  selection-background-color: {a.fill}; selection-color: {a.on_fill}; }}
QLineEdit:hover, QComboBox:hover, QSpinBox:hover {{ border-color: {t.muted}; }}
QLineEdit:focus, QComboBox:focus, QSpinBox:focus {{ border-color: {a.mark}; }}
QLineEdit:disabled, QComboBox:disabled {{ background: {t.panel}; border-color: {t.line}; }}
QSpinBox QLineEdit {{ background: transparent; border: none; padding: 0; min-height: 0; }}
QSlider::groove:horizontal {{ background: {mix(t.raised, t.line, 0.5)}; height: 6px; border-radius: 3px; }}
QSlider::sub-page:horizontal {{ background: {a.mark}; border-radius: 3px; }}
QSlider::handle:horizontal {{ background: {a.fill}; border: 2px solid {t.bg}; width: 16px; margin: -7px 0;
                              border-radius: 10px; }}
QSlider::handle:horizontal:hover {{ background: {hover_fill}; }}
QLineEdit#bare {{ background: transparent; border: none; padding: 0; }}
QFrame#fieldbox {{ background: {t.field}; border: 1px solid {t.line}; border-radius: 8px; }}
QFrame#fieldbox:hover {{ border-color: {t.muted}; }}
QFrame#fieldbox[active="true"] {{ border-color: {a.mark}; }}
QFrame#fieldbox:disabled {{ background: {t.panel}; border-color: {t.line}; }}
QComboBox {{ padding-right: 28px; }}
QComboBox::drop-down {{ border: none; width: 26px; }}
QComboBox::down-arrow {{ image: none; }}
QComboBox QAbstractItemView {{ background: {t.field}; border: 1px solid {t.line}; outline: none; padding: 4px;
                               selection-background-color: {a.fill}; selection-color: {a.on_fill}; }}
QMenu {{ background: {t.field}; border: 1px solid {t.line}; padding: 5px; }}
QMenu::item {{ padding: 7px 26px 7px 12px; border-radius: 6px; background: transparent; }}
QMenu::item:selected {{ background: {a.fill}; color: {a.on_fill}; }}
QMenu::separator {{ background: {t.line}; height: 1px; margin: 5px 8px; }}
QCheckBox {{ background: transparent; spacing: 9px; }}
QScrollArea {{ background: transparent; border: none; }}
QScrollArea > QWidget > QWidget {{ background: transparent; }}
QScrollArea#words:focus {{ border: 1px solid {a.mark}; border-radius: 4px; }}
QListWidget {{ background: transparent; border: none; outline: none; }}
QListWidget::item, QListWidget::item:hover, QListWidget::item:selected {{ background: transparent; border: none; }}
QScrollBar:vertical {{ background: transparent; width: 10px; margin: 2px; }}
QScrollBar::handle:vertical {{ background: {mix(t.line, t.muted, 0.35)}; border-radius: 3px; min-height: 30px; }}
QScrollBar::handle:vertical:hover {{ background: {t.muted}; }}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{ height: 0; }}
QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical {{ background: transparent; }}
QPlainTextEdit#log {{ background: {t.panel}; border: 1px solid {t.line}; border-radius: 8px; padding: 6px;
                      font-family: {family(MONO_FAMILIES, "monospace")}; font-size: {SMALL}px; color: {t.muted}; }}
QToolTip {{ background: {t.panel}; color: {t.text}; border: 1px solid {t.line}; padding: 5px; }}
"""


# -- Text that comes from files ------------------------------------------------

# Nothing is drawn for these either, although Unicode does not count them as format characters.
_BLANKS = {0x034F, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x2065, 0x3164, 0xFFA0, *range(0xFFF0, 0xFFF9)}
_SIGNS = {*range(0x0600, 0x0606), 0x06DD, 0x070F, 0x0890, 0x0891, 0x08E2, 0x110BD, 0x110CD}    # and these are drawn
_JOINERS = {0x180E, 0x200C, 0x200D}
_SELECTORS = {*range(0x180B, 0x180E), 0x180F, *range(0xFE00, 0xFE10), *range(0xE0100, 0xE01F0)}
# The flags of England, Scotland and Wales: a black flag and invisible letters.
_FLAGS = re.compile("\U0001F3F4(?:" + "|".join("".join(chr(0xE0000 + ord(c)) for c in land)
                                               for land in ("gbeng", "gbsct", "gbwls")) + ")\U000E007F")


def _takes_joiners(ch: str) -> bool:
    """An emoji, or a letter of a script in which an invisible character can change how it is drawn. Latin, Greek
    and Cyrillic, which come before, are not: there it would only make two different names look the same."""
    return ch != "" and ord(ch) >= 0x0590 and unicodedata.category(ch)[0] in "LMS"


def _hidden(text: str, i: int) -> bool:
    """Whether the character at `i` could break the line, change how the rest reads, or go unnoticed."""
    code, before, after = ord(text[i]), text[i - 1:i], text[i + 1:i + 2]
    if code in _JOINERS:        # some Indian scripts also end words with one, after the sign that drops the vowel
        return not (_takes_joiners(before) and _takes_joiners(after) or before and unicodedata.combining(before) == 9)
    if code in _SELECTORS:      # they choose one of the drawings of what is before: emoji, keys such as 1 or #, kanji
        return not (after == "\u20e3" or before and before in "©®‼⁉〰"
                    or _takes_joiners(before) and ord(before) not in _SELECTORS)
    kind = unicodedata.category(text[i])
    return (kind in ("Cc", "Cs", "Zl", "Zp") or kind == "Cf" and code not in _SIGNS or code in _BLANKS
            or 0xFDD0 <= code <= 0xFDEF or code & 0xFFFE == 0xFFFE or 0xE0000 <= code <= 0xE0FFF)


def clean_text(text: str) -> str:
    """Safe to show in one line: a file name can carry line breaks, marks that reverse how it reads, or characters
    nobody sees. What real languages and emoji need to be drawn well stays."""
    if text.isascii() and text.isprintable():
        return text
    flags = {i for m in _FLAGS.finditer(text) for i in range(*m.span())}
    return "".join("�" if i not in flags and _hidden(text, i) else ch for i, ch in enumerate(text))


def breakable(text: str) -> str:
    """Lets a label wrap a path or a long name anywhere sensible; the marks added have no width."""
    text = re.sub(r"([\\/_.\-])(?=[^\s\\/_.\-])", "\\1\u200b", text)
    return re.sub(r"([^\s\u200b]{24})(?=[^\s\u200b])", "\\1\u200b", text)


def plain_tooltip(text: str) -> str:
    """Tooltips guess whether a text is HTML; this one is always shown as it is."""
    lines = [clean_text(line) for line in text.split("\n")]
    if not any("<" in line or "&" in line for line in lines):
        return "\n".join(lines)
    return "<qt>" + "<br>".join(html.escape(line) for line in lines) + "</qt>"


# -- Animations ----------------------------------------------------------------

ANIMATION_MS = 150


class _Slide(QVariantAnimation):
    """A number that moves to its target; it jumps when the widget is not on screen."""

    def __init__(self, parent: QWidget, apply, value: float = 0.0):
        super().__init__(parent)
        self._apply = apply
        self.now = value
        self.setEasingCurve(QEasingCurve.Type.OutCubic)
        self.valueChanged.connect(self._step)

    def _step(self, value):
        if value is not None:
            self.now = float(value)
            self._apply(self.now)

    def go(self, target: float):
        self.stop()
        if self.parent().isVisible() and abs(target - self.now) > 1e-6:
            self.setDuration(ANIMATION_MS)
            self.setStartValue(float(self.now))
            self.setEndValue(float(target))
            self.start()
        else:
            self._step(target)

    def running(self) -> bool:
        return self.state() == QAbstractAnimation.State.Running


# -- Icons ---------------------------------------------------------------------
# 24 x 24 outlines. {c} is replaced by the colour.

_LOCK_BODY = '<rect x="5" y="10.5" width="14" height="10" rx="2.2"/><path d="M12 14.6v2.2"/>'
_FILE = '<path d="M13.8 3.5H7.3A1.8 1.8 0 0 0 5.5 5.3v13.4a1.8 1.8 0 0 0 1.8 1.8h9.4a1.8 1.8 0 0 0 1.8-1.8V8.2z"/>' \
        '<path d="M13.6 3.7v4.7h4.7"/>'
ICONS = {
    "lock": _LOCK_BODY + '<path d="M8 10.5V7.6a4 4 0 0 1 8 0v2.9"/>',
    "unlock": _LOCK_BODY + '<path d="M8 10.5V7.1a4 4 0 0 1 7.6-1.7"/>',
    "verify": '<circle cx="10.6" cy="10.6" r="6.8"/><path d="M15.6 15.6l4.9 4.9M7.7 10.8l2.1 2.1 3.8-4.2"/>',
    "file": _FILE,
    "locked_file": _FILE + '<rect x="8.6" y="13.2" width="6.8" height="4.4" rx="1"/>'
                           '<path d="M10.2 13.2v-1.1a1.8 1.8 0 0 1 3.6 0v1.1"/>',
    "folder": '<path d="M3.5 7a2 2 0 0 1 2-2h3.7l2.3 2.5h7a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2h-13a2 2 0 0 1-2-2z"/>',
    "open_folder": '<path d="M3.5 17.3V7a2 2 0 0 1 2-2h3.7l2.3 2.5h5.5a2 2 0 0 1 2 2v1.2"/>'
                   '<path d="M3.6 18l2.1-6a2 2 0 0 1 1.9-1.3h12.1a1.4 1.4 0 0 1 1.3 1.9l-2 5.6a2 2 0 0 1-1.9 1.3H4.6'
                   'a1.1 1.1 0 0 1-1-1.5z"/>',
    "key": '<circle cx="8" cy="15.8" r="4.2"/><path d="M11 12.8L19.8 4M16 7.8l3 3M13 10.8l2 2"/>',
    "shield": '<path d="M12 3l7.5 2.7v5.5c0 4.6-3 8.1-7.5 9.8-4.5-1.7-7.5-5.2-7.5-9.8V5.7z"/>',
    "eye": '<path d="M2.5 12S6 5.8 12 5.8 21.5 12 21.5 12 18 18.2 12 18.2 2.5 12 2.5 12z"/>'
           '<circle cx="12" cy="12" r="2.9"/>',
    "eye_off": '<path d="M10 6a9.6 9.6 0 0 1 2-.2c6 0 9.5 6.2 9.5 6.2a17 17 0 0 1-2.7 3.4M6.4 7.6A16.6 16.6 0 0 0 2.5 12'
               'S6 18.2 12 18.2a9.6 9.6 0 0 0 4.5-1.1M10 10a2.9 2.9 0 0 0 4 4M4 4l16 16"/>',
    "copy": '<rect x="8.8" y="8.8" width="11.7" height="11.7" rx="2"/>'
            '<path d="M15.2 8.8V5.5a2 2 0 0 0-2-2H5.5a2 2 0 0 0-2 2v7.7a2 2 0 0 0 2 2h3.3"/>',
    "refresh": '<path d="M19.9 10.8A8 8 0 0 0 5.6 7.2L3.8 9.3M3.8 4.6v4.7h4.7M4.1 13.2a8 8 0 0 0 14.3 3.6l1.8-2.1'
               'M20.2 19.4v-4.7h-4.7"/>',
    "close": '<path d="M6.5 6.5l11 11M17.5 6.5l-11 11"/>',
    "check": '<path d="M5 12.8l4.6 4.6L19 7.4"/>',
    "warning": '<path d="M10.5 4.9L3.2 17.6a1.7 1.7 0 0 0 1.5 2.6h14.6a1.7 1.7 0 0 0 1.5-2.6L13.5 4.9a1.7 1.7 0 0 0-3 0z"/>'
               '<path d="M12 9.6v4.2M12 16.9v.1"/>',
    "error": '<circle cx="12" cy="12" r="8.5"/><path d="M9.2 9.2l5.6 5.6M14.8 9.2l-5.6 5.6"/>',
    "success": '<circle cx="12" cy="12" r="8.5"/><path d="M8.2 12.3l2.6 2.6 5-5.4"/>',
    "chevron": '<path d="M9 5.5l6.5 6.5L9 18.5"/>',
    "chevron_down": '<path d="M5.5 9l6.5 6.5L18.5 9"/>',
    "theme": '<circle cx="12" cy="12" r="8.5"/><path d="M12 3.5a8.5 8.5 0 0 1 0 17z" fill="{c}"/>',
    "ready": '<circle cx="12" cy="12" r="4.5"/>',
    "running": '<path d="M12 4.5a7.5 7.5 0 1 1-7.1 5"/>',
    "skipped": '<path d="M5.5 6.5l7 5.5-7 5.5zM17.5 6.5v11"/>',
    "cancelled": '<circle cx="12" cy="12" r="8.5"/><path d="M6.2 6.2l11.6 11.6"/>',
}
STATE_ICONS = {"ok": "success", "partial": "warning", "error": "error", "ready": "ready", "running": "running",
               "skipped": "skipped", "cancelled": "cancelled", "success": "success", "warning": "warning"}


@lru_cache(maxsize=256)
def _renderer(name: str, color: str, stroke: float) -> QSvgRenderer:
    svg = (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="{{c}}" '
           f'stroke-width="{stroke}" stroke-linecap="round" stroke-linejoin="round">{ICONS[name]}</svg>')
    return QSvgRenderer(QByteArray(svg.replace("{c}", color).encode()))


def paint_icon(p: QPainter, name: str, rect: QRectF, color: str, stroke: float = 1.7):
    """Draws the vector itself, so it is sharp at any screen scale."""
    _renderer(name, color, stroke).render(p, QRectF(rect))


def icon_pixmap(name: str, size: int, color: str, scale: float = 1.0, gap: int = 0) -> QPixmap:
    px = max(1, round(size * scale))
    pm = QPixmap(px + round(gap * scale), px)
    pm.fill(Qt.GlobalColor.transparent)
    p = QPainter(pm)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    paint_icon(p, name, QRectF(0, 0, px, px), color)
    p.end()
    return pm


def make_icon(name: str, size: int = 18, color: str = "", disabled: str = "", gap: int = 0) -> QIcon:
    """For buttons and menus. `gap` leaves empty space at the right: Qt puts the text too close to the icon."""
    return _icon(name, size, color or theme.t.text, disabled or theme.t.disabled, gap)


@lru_cache(maxsize=128)
def _icon(name: str, size: int, color: str, disabled: str, gap: int) -> QIcon:
    """Holds one drawing per usual screen scale, so none is stretched."""
    icon = QIcon()
    for scale in (1.0, 1.25, 1.5, 1.75, 2.0, 2.5, 3.0):
        icon.addPixmap(icon_pixmap(name, size, color, scale, gap), QIcon.Mode.Normal)
        icon.addPixmap(icon_pixmap(name, size, disabled, scale, gap), QIcon.Mode.Disabled)
    return icon


class Icon(QWidget):
    """An icon as a widget. `color` is a token name, a state name, "accent" or empty for the text colour."""

    def __init__(self, name: str, size: int = 20, color: str = "", tile: int = 0, parent=None):
        super().__init__(parent)
        self._name, self._size, self._color, self._tile = name, size, color, tile
        side = tile or size
        self.setFixedSize(side, side)
        theme.changed.connect(self.update)

    def set_icon(self, name: str, color: str | None = None):
        self._name = name
        if color is not None:
            self._color = color
        self.update()

    def paintEvent(self, _e):  # noqa: N802
        color = _named_color(self._color) if self.isEnabled() else theme.t.disabled
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        if self._tile:
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(QColor(theme.tint() if self._color == "accent" else mix(theme.t.panel, color, 0.12)))
            p.drawRoundedRect(QRectF(self.rect()), self._tile * 0.24, self._tile * 0.24)
        off = (self.width() - self._size) / 2
        paint_icon(p, self._name, QRectF(off, off, self._size, self._size), color)


def _named_color(name: str) -> str:
    if not name:
        return theme.t.text
    if name == "accent":
        return theme.accent.ink
    return getattr(theme.t, name, None) or theme.state_color(name)


# -- The shield ----------------------------------------------------------------

@lru_cache(maxsize=1)
def _plates() -> tuple[QPainterPath, ...]:
    """The shield cut into three plates, bottom first, on the 24 x 24 grid of the icons."""
    shield = QPainterPath(QPointF(12, 2.2))
    shield.lineTo(20.2, 5.1)
    shield.lineTo(20.2, 11)
    shield.cubicTo(20.2, 16.2, 16.9, 20, 12, 21.8)
    shield.cubicTo(7.1, 20, 3.8, 16.2, 3.8, 11)
    shield.lineTo(3.8, 5.1)
    shield.closeSubpath()
    out = []
    for top, bottom in ((14.3, 30.0), (8.6, 13.0), (-9.0, 7.3)):    # the gaps between them are the seams
        band = QPainterPath()
        band.addPolygon(QPolygonF([QPointF(0, top - 1.4), QPointF(12, top + 1.4), QPointF(24, top - 1.4),
                                   QPointF(24, bottom - 1.4), QPointF(12, bottom + 1.4), QPointF(0, bottom - 1.4)]))
        band.closeSubpath()
        out.append(shield.intersected(band))
    return tuple(out)


def paint_shield(p: QPainter, rect: QRectF, plates: int, color: str, empty: str = ""):
    """A shield with `plates` of its three plates in place; the others are only outlined, in the colour `empty`."""
    p.save()
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    p.translate(rect.topLeft())
    p.scale(rect.width() / 24, rect.height() / 24)
    for i, path in enumerate(_plates()):
        if i < plates:
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(QColor(color))
        else:
            p.setPen(QPen(QColor(empty), 1.0))
            p.setBrush(Qt.BrushStyle.NoBrush)
        p.drawPath(path)
    p.restore()


class Shield(QWidget):
    """The mark of the app, next to its name."""

    def __init__(self, size: int):
        super().__init__()
        self.setFixedSize(size, size)
        theme.changed.connect(self.update)

    def paintEvent(self, _e):  # noqa: N802
        paint_shield(QPainter(self), QRectF(self.rect()), 3, theme.accent.mark)


# -- Keyboard focus ------------------------------------------------------------

_KEYBOARD = (Qt.FocusReason.TabFocusReason, Qt.FocusReason.BacktabFocusReason, Qt.FocusReason.ShortcutFocusReason)


class _KeyFocus:
    """Mixin: a clear focus ring, only when the focus came from the keyboard."""
    _ring = False
    _ring_radius = 8.0

    def focusInEvent(self, e):  # noqa: N802
        self._ring = e.reason() in _KEYBOARD
        super().focusInEvent(e)
        self.update()

    def focusOutEvent(self, e):  # noqa: N802
        self._ring = False
        super().focusOutEvent(e)
        self.update()

    def _paint_ring(self, p: QPainter, color: str = "", inset: float = 1.0):
        if self._ring:
            p.setRenderHint(QPainter.RenderHint.Antialiasing)
            p.setPen(QPen(QColor(color or theme.t.text), 2))
            p.setBrush(Qt.BrushStyle.NoBrush)
            p.drawRoundedRect(QRectF(self.rect()).adjusted(inset, inset, -inset, -inset),
                              self._ring_radius, self._ring_radius)


# -- Small helpers -------------------------------------------------------------

SPARE = (0, 1, 0, 1)      # around a text: at 125 % or 150 % its height is rounded down, and a "g" would lose its tail


class Text(QLabel):
    """A label that never reads its text as HTML. Styles: title, large, section, strong, muted, small or ""."""

    def __init__(self, text: str = "", style: str = "", wrap: bool = False, parent=None):
        super().__init__(parent)
        self.setTextFormat(Qt.TextFormat.PlainText)
        self.setContentsMargins(*SPARE)
        self.setObjectName(style)
        self.setWordWrap(wrap)
        self.setText(text)


def set_label_state(label: QLabel, state: str):
    """Colours a small label by state through the style sheet, so a theme change needs no extra work."""
    if label.property("state") != state:
        label.setProperty("state", state)
        label.style().unpolish(label)
        label.style().polish(label)


class ElidedText(QLabel):
    """One line that shortens itself in the middle instead of pushing the layout wider.
    A message is not shortened: `set_lines` shows all of it, on as many lines as it needs."""

    def __init__(self, text: str = "", style: str = "", parent=None):
        super().__init__(parent)
        self._full = None            # everything it says, whether or not there is room to show it
        self.setTextFormat(Qt.TextFormat.PlainText)
        self.setContentsMargins(*SPARE)
        self.setObjectName(style)
        self.setText(text)

    def setText(self, text: str):  # noqa: N802
        self._show(clean_text(text), wrap=False)

    def set_lines(self, *lines: str):
        self._show("\n".join(clean_text(line) for line in lines if line), wrap=True)

    def _show(self, text: str, wrap: bool):
        if text == self._full and wrap == self.wordWrap():
            return
        self._full = text
        # A fixed height would be the one of a single line.
        self.setSizePolicy(QSizePolicy.Policy.Ignored,
                           QSizePolicy.Policy.Preferred if wrap else QSizePolicy.Policy.Fixed)
        self.setWordWrap(wrap)
        super().setText(breakable(text) if wrap else text)
        self.setAccessibleName(text)

    def is_elided(self) -> bool:
        return not self.wordWrap() and self.fontMetrics().horizontalAdvance(self.text()) > self.contentsRect().width()

    def minimumSizeHint(self):  # noqa: N802
        return QSize(10, super().minimumSizeHint().height())

    def paintEvent(self, e):  # noqa: N802
        if self.wordWrap():
            super().paintEvent(e)
            return
        p = QPainter(self)
        p.setPen(self.palette().color(QPalette.ColorRole.WindowText))
        rect = self.contentsRect()
        p.drawText(rect, int(self.alignment() | Qt.AlignmentFlag.AlignVCenter),
                   self.fontMetrics().elidedText(self.text(), Qt.TextElideMode.ElideMiddle, rect.width()))


class Button(_KeyFocus, QPushButton):
    """Push button. Kinds: "" (normal), primary, danger, ghost."""

    def __init__(self, text: str = "", kind: str = "", icon: str = "", parent=None):
        super().__init__(text, parent)
        self.setObjectName(kind)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self._icon = icon
        theme.changed.connect(self._refresh_icon)
        self._refresh_icon()

    def set_icon(self, name: str):
        self._icon = name
        self._refresh_icon()

    def _refresh_icon(self):
        if self._icon:
            t, kind = theme.t, self.objectName()
            color = {"primary": theme.accent.on_fill, "danger": t.err, "ghost": t.muted}.get(kind, t.text)
            self.setIconSize(QSize(18 + 4, 18))
            self.setIcon(make_icon(self._icon, 18, color, t.muted if kind in ("primary", "danger") else t.disabled, 4))

    def paintEvent(self, e):  # noqa: N802
        super().paintEvent(e)
        if self._ring:
            self._paint_ring(QPainter(self))


def too_soon(since: float) -> bool:
    """Whether what is pressed now can still be the second half of a double click, or came just too late."""
    return time.monotonic() - since <= QApplication.doubleClickInterval() / 1000 + 0.2


class TurnButton(Button):
    """A button that appears where another one was. A click or a key meant for the one before does nothing."""
    KEYS = (Qt.Key.Key_Space, Qt.Key.Key_Return, Qt.Key.Key_Enter, Qt.Key.Key_Select)
    _since = 0.0

    def showEvent(self, e):  # noqa: N802
        super().showEvent(e)
        if not e.spontaneous():         # not when the whole window comes back from being minimised
            self._since = time.monotonic()

    def mousePressEvent(self, e):  # noqa: N802
        if not too_soon(self._since):
            super().mousePressEvent(e)

    def keyPressEvent(self, e):  # noqa: N802
        if e.key() not in self.KEYS or not (e.isAutoRepeat() or too_soon(self._since)):
            super().keyPressEvent(e)


class IconButton(_KeyFocus, QToolButton):
    """Square button with only an icon. `label` is its tooltip and what screen readers say."""
    _ring_radius = 7.0

    def __init__(self, icon: str, label: str, size: int = 30, parent=None):
        super().__init__(parent)
        self._icon = icon
        self.setFixedSize(size, size)
        self.setIconSize(QSize(18, 18))
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.set_label(label)
        theme.changed.connect(self._refresh_icon)
        self._refresh_icon()

    def set_label(self, label: str):
        self.setToolTip(plain_tooltip(label))
        self.setAccessibleName(label)

    def set_icon(self, name: str, label: str = ""):
        self._icon = name
        if label:
            self.set_label(label)
        self._refresh_icon()

    def _refresh_icon(self):
        self.setIcon(make_icon(self._icon, 18, theme.t.muted))

    def paintEvent(self, e):  # noqa: N802
        super().paintEvent(e)
        if self._ring:
            self._paint_ring(QPainter(self))


class CheckBox(_KeyFocus, QCheckBox):
    """Check box that draws its own tick (a style sheet could only do it with an image file on disk).
    With `wrap`, a text that does not fit takes more lines instead of being cut short."""
    TEXT_AT = 27

    def __init__(self, text: str = "", wrap: bool = False, parent=None):
        super().__init__(text, parent)
        self._wrap = wrap
        if wrap:            # as it comes, its height is the one of a single line
            self.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Preferred)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        theme.changed.connect(self.update)

    def _line(self) -> int:
        """Height with one line of text."""
        return max(24, self.fontMetrics().height() + 6)

    def sizeHint(self):  # noqa: N802
        return QSize(self.TEXT_AT + self.fontMetrics().horizontalAdvance(self.text()) + 6, self._line())

    def minimumSizeHint(self):  # noqa: N802
        return QSize(120, self._line()) if self._wrap else self.sizeHint()

    def hasHeightForWidth(self):  # noqa: N802
        return self._wrap

    def heightForWidth(self, width: int):  # noqa: N802
        area = QRect(0, 0, max(40, width - self.TEXT_AT), 10_000)
        text = self.fontMetrics().boundingRect(area, int(Qt.TextFlag.TextWordWrap), self.text())
        return max(self._line(), text.height() + 6)

    def hitButton(self, pos):  # noqa: N802
        return self.rect().contains(pos)

    def paintEvent(self, _e):  # noqa: N802
        t, a, on = theme.t, theme.accent, self.isEnabled()
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        box = QRectF(1.5, ((self._line() if self._wrap else self.height()) - 17) / 2, 17, 17)   # next to the first line
        if self.isChecked():
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(QColor(a.fill if on else t.line))
            p.drawRoundedRect(box, 5, 5)
            paint_icon(p, "check", box.adjusted(1.5, 1.5, -1.5, -1.5), a.on_fill if on else t.muted, 3.2)
        else:
            p.setPen(QPen(QColor(t.muted if on else t.line), 1.3))
            p.setBrush(QColor(t.field))
            p.drawRoundedRect(box.adjusted(0.5, 0.5, -0.5, -0.5), 5, 5)
        if self._ring:
            p.setPen(QPen(QColor(t.text), 2))
            p.setBrush(Qt.BrushStyle.NoBrush)
            p.drawRoundedRect(box.adjusted(-0.5, -0.5, 0.5, 0.5), 6, 6)
        p.setPen(QColor(t.text if on else t.disabled))
        area = self.rect().adjusted(self.TEXT_AT, 0, 0, 0)
        flags = Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft
        if self._wrap:
            p.drawText(area, int(flags | Qt.TextFlag.TextWordWrap), self.text())
        else:
            p.drawText(area, int(flags),
                       self.fontMetrics().elidedText(self.text(), Qt.TextElideMode.ElideRight, area.width()))


class ComboBox(QComboBox):
    """Combo box with the arrow of the icon set. `items` are (text, value) pairs."""

    def __init__(self, items=(), current=None, parent=None):
        super().__init__(parent)
        for label, value in items:
            self.addItem(label, value)
        if current is not None and self.findData(current) >= 0:
            self.setCurrentIndex(self.findData(current))
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self.setMinimumContentsLength(8)       # long texts are shortened, they do not widen the column
        self.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        theme.changed.connect(self.update)

    def wheelEvent(self, e):  # noqa: N802
        e.ignore()                             # scrolling the column must not change an option by accident

    def paintEvent(self, _e):  # noqa: N802
        p = QPainter(self)
        opt = QStyleOptionComboBox()
        self.initStyleOption(opt)
        self.style().drawComplexControl(QStyle.ComplexControl.CC_ComboBox, opt, p, self)
        opt.currentText = self.fontMetrics().elidedText(opt.currentText, Qt.TextElideMode.ElideRight, self.width() - 42)
        self.style().drawControl(QStyle.ControlElement.CE_ComboBoxLabel, opt, p, self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        paint_icon(p, "chevron_down", QRectF(self.width() - 25, (self.height() - 14) / 2, 14, 14),
                   theme.t.muted if self.isEnabled() else theme.t.disabled, 2.2)


class Slider(_KeyFocus, QSlider):
    """Horizontal slider, with the focus ring of the other controls."""

    def __init__(self, least: int, most: int, parent=None):
        super().__init__(Qt.Orientation.Horizontal, parent)
        self.setRange(least, most)
        self.setPageStep(8)
        self.setMinimumHeight(30)

    def paintEvent(self, e):  # noqa: N802
        super().paintEvent(e)
        if self._ring:
            self._paint_ring(QPainter(self))


class NumberBox(QSpinBox):
    """A number to type, or to change with the arrow keys. One out of the range becomes the nearest that is in it."""

    def __init__(self, least: int, most: int, parent=None):
        super().__init__(parent)
        self.setRange(least, most)
        self.setButtonSymbols(QSpinBox.ButtonSymbols.NoButtons)     # a style sheet can only draw them from image files
        self.setCorrectionMode(QSpinBox.CorrectionMode.CorrectToNearestValue)
        self.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.setFixedWidth(64)

    def keyPressEvent(self, e):  # noqa: N802
        super().keyPressEvent(e)
        if e.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter):
            e.accept()          # it accepts the number, and Qt would also press the default button of the dialog


class PasswordText(QLabel):
    """A password to be read: letters of one width, cut at any of them to go on in the next line. It always takes the
    height of the longest one, so that nothing around it moves. Each letter is drawn by itself, because some fonts join
    two into one sign ("!=", "->"). It cannot be selected: from here nothing gets to the clipboard."""

    def __init__(self, longest: int, parent=None):
        super().__init__(parent)
        self.setTextFormat(Qt.TextFormat.PlainText)
        self._longest = longest

    def _grid(self, width: int) -> tuple:
        """(font, width and height of a letter, how many fit in a line)."""
        font = ui_font(16, mono=True)
        fm = QFontMetrics(font)
        wide = fm.horizontalAdvance("W") + 1
        return font, wide, fm.height() + 3, max(1, width // wide)

    def hasHeightForWidth(self):  # noqa: N802
        return True

    def heightForWidth(self, width: int):  # noqa: N802
        _font, _wide, high, columns = self._grid(width)
        return -(-self._longest // columns) * high

    def sizeHint(self):  # noqa: N802
        return QSize(400, self.heightForWidth(400))

    def minimumSizeHint(self):  # noqa: N802
        return QSize(200, self._grid(200)[2])

    def paintEvent(self, _e):  # noqa: N802
        font, wide, high, columns = self._grid(self.width())
        p = QPainter(self)
        p.setFont(font)
        p.setPen(QColor(theme.t.text))
        for i, letter in enumerate(self.text()):
            p.drawText(QRect(i % columns * wide, i // columns * high, wide, high), int(Qt.AlignmentFlag.AlignCenter),
                       letter)


class FieldBox(QFrame):
    """A line edit with buttons inside its frame. Unlike QLineEdit actions, Tab can reach them."""

    def __init__(self, edit: QLineEdit, *buttons: QWidget, parent=None):
        super().__init__(parent)
        self.setObjectName("fieldbox")
        self.edit = edit
        edit.setObjectName("bare")
        edit.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        edit.installEventFilter(self)
        lay = QHBoxLayout(self)
        lay.setContentsMargins(11, 3, 4, 3)
        lay.setSpacing(2)
        lay.addWidget(edit, 1)
        for b in buttons:
            lay.addWidget(b)
        self.setFixedHeight(38)
        self.setFocusProxy(edit)

    def eventFilter(self, obj, e):  # noqa: N802
        if obj is self.edit and e.type() in (QEvent.Type.FocusIn, QEvent.Type.FocusOut):
            self.setProperty("active", e.type() == QEvent.Type.FocusIn)
            self.style().unpolish(self)
            self.style().polish(self)
        return False


class Card(QFrame):
    """Framed surface. Add the content to `body`."""

    def __init__(self, margin: int = 14, spacing: int = 8, parent=None):
        super().__init__(parent)
        self.setObjectName("card")
        self.body = QVBoxLayout(self)
        self.body.setContentsMargins(margin, margin, margin, margin)
        self.body.setSpacing(spacing)


class SectionTitle(QWidget):
    """Title of a group, with optional buttons at its right."""

    def __init__(self, text: str, *actions: QWidget, parent=None):
        super().__init__(parent)
        self.label = Text(text, "section")
        lay = QHBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(4)
        lay.addWidget(self.label)
        lay.addStretch(1)
        for a in actions:
            lay.addWidget(a)
        if actions:        # hiding a button (it may only apply to one mode) must not move what is below
            self.setMinimumHeight(max(a.sizeHint().height() for a in actions))


class ThinProgress(QProgressBar):
    """Slim bar. `set_state` picks the colour: running, ok, error, partial..."""

    def __init__(self, height: int = 4, parent=None):
        super().__init__(parent)
        self._state = "running"
        self.setRange(0, 1000)
        self.setTextVisible(False)
        self.setFixedHeight(height)
        theme.changed.connect(self.update)

    def set_fraction(self, fraction: float):
        self.setValue(round(min(max(fraction, 0.0), 1.0) * 1000))

    def set_state(self, state: str):
        self._state = state
        self.update()

    def paintEvent(self, _e):  # noqa: N802
        r, h = QRectF(self.rect()), self.height()
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor(mix(theme.t.raised, theme.t.line, 0.5)))
        p.drawRoundedRect(r, h / 2, h / 2)
        span = self.maximum() - self.minimum()
        done = (self.value() - self.minimum()) / span if span > 0 else 0.0
        if done > 0:
            p.setBrush(QColor(theme.accent.mark if self._state == "running" else theme.state_color(self._state)))
            p.drawRoundedRect(QRectF(0, 0, max(h, r.width() * done), h), h / 2, h / 2)


# -- One choice out of a few ---------------------------------------------------

class _Choice(_KeyFocus, QRadioButton):
    """Base of the cards and the segments. A real radio button, so screen readers and Tab treat it as one."""

    def __init__(self, value: str, parent=None):
        super().__init__(parent)
        self.value = value
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setAttribute(Qt.WidgetAttribute.WA_Hover)
        self.setFocusPolicy(Qt.FocusPolicy.ClickFocus)
        self.toggled.connect(self._tab_stop)
        theme.changed.connect(self.update)

    def _tab_stop(self, on: bool):
        """Tab always arrives at the chosen one. From another, one arrow key would change the choice unnoticed."""
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus if on else Qt.FocusPolicy.ClickFocus)

    def hitButton(self, pos):  # noqa: N802
        return self.rect().contains(pos)

    def keyPressEvent(self, e):  # noqa: N802
        step = {Qt.Key.Key_Left: -1, Qt.Key.Key_Up: -1, Qt.Key.Key_Right: 1, Qt.Key.Key_Down: 1}.get(e.key())
        if step is None:
            super().keyPressEvent(e)
            return
        group = [w for w in self.parent().findChildren(_Choice) if w.isEnabled() and not w.isHidden()]
        i = group.index(self) + step
        if 0 <= i < len(group):
            group[i].setFocus(Qt.FocusReason.TabFocusReason)
            group[i].click()


class _LevelCard(_Choice):
    SHIELD = 38
    PAD = 9

    def __init__(self, value: str, title: str, line: str, plates: int, parent=None):
        super().__init__(value, parent)
        self._title, self._line, self._n = title, line, plates
        self._ring_radius = RADIUS
        self.setText(title)
        self.setAccessibleName(title)
        self.setAccessibleDescription(line)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self._sel = _Slide(self, lambda _v: self.update())
        self.toggled.connect(lambda on: self._sel.go(1.0 if on else 0.0))

    def _fonts(self):
        return ui_font(SECTION, QFont.Weight.DemiBold), ui_font(SMALL)

    def height_for(self, width: int) -> int:
        """Height that shows the whole text at this width, whatever font the system has."""
        big, small = self._fonts()
        text = QFontMetrics(small).boundingRect(
            QRect(0, 0, max(20, width - 2 * self.PAD), 1000), int(Qt.TextFlag.TextWordWrap), self._line)
        return 10 + self.SHIELD + 5 + QFontMetrics(big).height() + 2 + text.height() + 10

    def sizeHint(self):  # noqa: N802
        return QSize(108, self.height_for(108))

    def minimumSizeHint(self):  # noqa: N802
        return QSize(80, 80)

    def paintEvent(self, _e):  # noqa: N802
        t, a, s = theme.t, theme.accent, self._sel.now
        on = self.isEnabled()
        hover = on and self.underMouse()
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        fill = mix(mix(t.panel, t.raised, 0.55 if hover else 0.0), theme.tint() if on else t.raised, s)
        edge = mix(t.muted if hover else t.line, a.mark if on else t.disabled, s)
        width = 1.0 + 0.8 * s
        p.setPen(QPen(QColor(edge), width))
        p.setBrush(QColor(fill))
        half = width / 2
        p.drawRoundedRect(QRectF(self.rect()).adjusted(half, half, -half, -half), RADIUS, RADIUS)

        plate = mix(t.muted, a.mark, s) if on else t.disabled
        x, w = self.PAD, self.width() - 2 * self.PAD
        paint_shield(p, QRectF((self.width() - self.SHIELD) / 2, 10, self.SHIELD, self.SHIELD), self._n, plate,
                     mix(t.line, plate, 0.45))
        if self.isChecked():       # a tick as well: the selection is not told by colour alone
            badge = QRectF(self.width() - 23, 7, 16, 16)
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(QColor(a.fill if on else t.line))
            p.drawEllipse(badge)
            paint_icon(p, "check", badge.adjusted(2.5, 2.5, -2.5, -2.5), a.on_fill if on else t.muted, 3.4)

        big, small = self._fonts()
        y = 10 + self.SHIELD + 5
        h = QFontMetrics(big).height()
        p.setFont(big)
        p.setPen(QColor(t.text if on else t.disabled))
        p.drawText(QRect(x - 4, y, w + 8, h), int(Qt.AlignmentFlag.AlignCenter), self._title)
        p.setFont(small)
        p.setPen(QColor(t.muted if on else t.disabled))
        p.drawText(QRect(x, y + h + 2, w, self.height() - y - h - 2),
                   int(Qt.AlignmentFlag.AlignHCenter | Qt.AlignmentFlag.AlignTop | Qt.TextFlag.TextWordWrap), self._line)
        self._paint_ring(p, t.text, 1.0)


class LevelSelector(QWidget):
    """The protection level: three cards whose shield gains a plate with each level.

    `levels` are (value, title, line), the lightest first. The engine defines them, not this widget."""
    changed = Signal(str)

    def __init__(self, levels, default: str, note: str = "", parent=None):
        super().__init__(parent)
        self._default = default
        self.setAccessibleName("Protection level")
        self._cards: dict[str, _LevelCard] = {}
        holder = QWidget()
        self._row = QHBoxLayout(holder)
        self._row.setContentsMargins(0, 0, 0, 0)
        self._row.setSpacing(8)
        for i, (value, title, line) in enumerate(levels):
            card = _LevelCard(value, title, line, i + 1, holder)
            card.toggled.connect(lambda on, v=value: self._picked(v, on))
            self._row.addWidget(card, 1)
            self._cards[value] = card
        self._detail = Text("", "strong", wrap=True)
        self._detail.hide()
        small = Text(note, "small", wrap=True)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(0)
        lay.addWidget(holder)
        lay.addSpacing(6)
        lay.addWidget(self._detail)
        lay.addWidget(small)
        self._quiet = True
        self._cards[default].setChecked(True)
        self._quiet = False
        self._last = default

    def _picked(self, value: str, on: bool):
        if on and not self._quiet and value != self._last:
            self._last = value
            self.changed.emit(value)

    def value(self) -> str:
        return next(v for v, c in self._cards.items() if c.isChecked())

    def set_value(self, value: str):
        """Selects a level; an unknown one (an old or edited setting) becomes the default, never a weaker one."""
        self._cards[value if value in self._cards else self._default].setChecked(True)

    def set_detail(self, text: str):
        """What the selected level costs (memory, time). The window knows it, this widget does not."""
        self._detail.setText(text)
        self._detail.setVisible(bool(text))

    def _fit(self):
        width = (self.width() - 2 * self._row.spacing()) // 3
        height = max(c.height_for(width) for c in self._cards.values())
        for c in self._cards.values():
            if c.height() != height or c.minimumHeight() != height:
                c.setFixedHeight(height)

    def resizeEvent(self, e):  # noqa: N802
        super().resizeEvent(e)
        self._fit()

    def changeEvent(self, e):  # noqa: N802
        super().changeEvent(e)
        if e.type() in (QEvent.Type.FontChange, QEvent.Type.StyleChange) and hasattr(self, "_last"):
            self._fit()


class _Segment(_Choice):
    def __init__(self, value: str, text: str, icon: str, parent=None):
        super().__init__(value, parent)
        self._icon = icon
        self._ring_radius = 7
        self.setText(text)
        self.setAccessibleName(text)

    def sizeHint(self):  # noqa: N802
        width = QFontMetrics(ui_font(SECTION, QFont.Weight.DemiBold)).horizontalAdvance(self.text())
        return QSize(width + (18 + 7 if self._icon else 0) + 32, 34)

    minimumSizeHint = sizeHint

    def paintEvent(self, _e):  # noqa: N802
        t = theme.t
        if not self.isEnabled():
            color = t.muted if self.isChecked() else t.disabled
        elif self.isChecked():
            color = theme.accent.on_fill
        else:
            color = t.text if self.underMouse() else t.muted
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        font = ui_font(SECTION, QFont.Weight.DemiBold)
        p.setFont(font)
        text_w = QFontMetrics(font).horizontalAdvance(self.text())
        x = (self.width() - text_w - (25 if self._icon else 0)) / 2
        if self._icon:
            paint_icon(p, self._icon, QRectF(x, (self.height() - 18) / 2, 18, 18), color, 1.9)
            x += 25
        p.setPen(QColor(color))
        p.drawText(QRectF(x, 0, text_w + 2, self.height()), int(Qt.AlignmentFlag.AlignVCenter), self.text())
        self._paint_ring(p, color, 2.0)


class SegmentedControl(QWidget):
    """Encrypt / Decrypt / Verify, with a marker that slides under the chosen one."""
    changed = Signal(str)

    MODES = (("encrypt", "Encrypt", "lock"), ("decrypt", "Decrypt", "unlock"), ("verify", "Verify", "verify"))

    def __init__(self):
        super().__init__()
        self.setAccessibleName("Mode")
        self.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)
        self._segments: dict[str, _Segment] = {}
        lay = QHBoxLayout(self)
        lay.setContentsMargins(4, 4, 4, 4)
        lay.setSpacing(2)
        for v, text, icon in self.MODES:
            seg = _Segment(v, text, icon, self)
            lay.addWidget(seg)
            self._segments[v] = seg
        first = self._last = self.MODES[0][0]
        self._segments[first].setChecked(True)
        for v, seg in self._segments.items():
            seg.toggled.connect(lambda on, v=v: self._picked(v, on))
        self._from = self._to = first
        self._slide = _Slide(self, lambda _v: self.update(), 1.0)
        theme.changed.connect(self.update)

    def _picked(self, value: str, on: bool):
        if on and value != self._last:
            self._from, self._to, self._last = self._last, value, value
            self._slide.stop()
            self._slide.now = 0.0
            self._slide.go(1.0)
            self.changed.emit(value)

    def value(self) -> str:
        return self._last

    def set_value(self, value: str):
        if value in self._segments:
            self._segments[value].setChecked(True)

    def paintEvent(self, _e):  # noqa: N802
        t = theme.t
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setPen(QPen(QColor(t.line), 1))
        p.setBrush(QColor(t.panel))
        p.drawRoundedRect(QRectF(self.rect()).adjusted(0.5, 0.5, -0.5, -0.5), RADIUS, RADIUS)
        a, b, k = self._segments[self._from].geometry(), self._segments[self._to].geometry(), self._slide.now
        rect = QRectF(a.x() + (b.x() - a.x()) * k, b.y(), a.width() + (b.width() - a.width()) * k, b.height())
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor(theme.accent.fill if self.isEnabled() else t.raised))
        p.drawRoundedRect(rect, 7, 7)


# -- Password strength ---------------------------------------------------------

class _Segments(QWidget):
    COUNT, GAP = 4, 4

    def __init__(self, parent=None):
        super().__init__(parent)
        self.state = ""
        self.fill = _Slide(self, lambda _v: self.update())
        self.setFixedHeight(5)

    def paintEvent(self, _e):  # noqa: N802
        n, h = self.COUNT, self.height()
        width = (self.width() - self.GAP * (n - 1)) / n
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setPen(Qt.PenStyle.NoPen)
        for i in range(n):
            x = i * (width + self.GAP)
            p.setBrush(QColor(theme.t.line))
            p.drawRoundedRect(QRectF(x, 0, width, h), h / 2, h / 2)
            part = min(max(self.fill.now * n - i, 0.0), 1.0)
            if part > 0:
                p.setBrush(QColor(theme.state_color(self.state)))
                p.drawRoundedRect(QRectF(x, 0, max(h, width * part), h), h / 2, h / 2)


class StrengthMeter(QWidget):
    """Four segments and a text. It is told the strength; it never sees the password."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self._bar = _Segments()
        self.label = Text("", "small", wrap=True)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(6)
        lay.addWidget(self._bar)
        lay.addWidget(self.label)
        theme.changed.connect(self._bar.update)

    def set_strength(self, fraction: float, text: str, state: str = ""):
        """`state` is weak, good or strong; empty while there is no password."""
        self._bar.state = state
        self.label.setText(text)
        self.setAccessibleName("Password strength")
        self.setAccessibleDescription(text)
        set_label_state(self.label, state)
        self._bar.fill.go(min(max(fraction, 0.0), 1.0))


# -- Queue ---------------------------------------------------------------------

def _centered(item) -> QHBoxLayout:
    row = QHBoxLayout()
    row.addStretch(1)
    if isinstance(item, QWidget):
        row.addWidget(item)
    else:
        row.addLayout(item)
    row.addStretch(1)
    return row


class DropZone(QFrame):
    """Receives files. Shows an invitation while it is empty, or the widget given to `set_content`."""
    dropped = Signal(list, list)        # paths, and what is not a file on this computer (a web address)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setAcceptDrops(True)
        self._drag = _Slide(self, lambda _v: self.update())
        self._title_text = ""
        self._icon = Icon("lock", 34, "accent", tile=72)
        self._title = Text("", "large")
        self._hint = Text("", "muted", wrap=True)
        for lbl in (self._title, self._hint):
            lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._hint.setFixedWidth(340)            # a fixed measure lets the label work out its height
        self._actions = QHBoxLayout()
        self._actions.setSpacing(8)
        empty = QWidget()
        lay = QVBoxLayout(empty)
        lay.setContentsMargins(24, 20, 24, 20)
        lay.setSpacing(0)
        lay.addStretch(1)
        lay.addWidget(self._icon, 0, Qt.AlignmentFlag.AlignHCenter)
        lay.addSpacing(18)
        lay.addWidget(self._title)
        lay.addSpacing(6)
        lay.addLayout(_centered(self._hint))     # with an alignment flag a wrapped label only gets one line
        lay.addSpacing(20)
        lay.addLayout(_centered(self._actions))
        lay.addStretch(1)
        self._stack = QStackedLayout(self)
        self._stack.setContentsMargins(6, 6, 6, 6)
        self._stack.addWidget(empty)
        theme.changed.connect(self.update)

    def set_message(self, icon: str, title: str, hint: str):
        """What the empty state says; one per mode."""
        self._icon.set_icon(icon)
        self._title_text = title
        self._title.setText(title)
        self._hint.setText(hint)

    def add_action(self, button: QWidget):
        """A button under the invitation, for people who do not drag files."""
        self._actions.addWidget(button)

    def set_content(self, widget: QWidget):
        self._stack.addWidget(widget)

    def set_empty(self, empty: bool):
        self._stack.setCurrentIndex(0 if empty or self._stack.count() < 2 else 1)
        self.update()

    def is_empty(self) -> bool:
        return self._stack.currentIndex() == 0

    def _set_drag(self, on: bool):
        self._title.setText("Release to add" if on else self._title_text)
        self._drag.go(1.0 if on else 0.0)

    @staticmethod
    def _accept_copy(e) -> bool:
        """Takes files only as a copy, whatever keys are held: after a move, the program they come from may delete
        them. What it cannot give as a copy is not taken."""
        if not (e.mimeData().hasUrls() and e.possibleActions() & Qt.DropAction.CopyAction):
            e.ignore()
            return False
        e.setDropAction(Qt.DropAction.CopyAction)
        e.accept()
        return True

    def dragEnterEvent(self, e):  # noqa: N802
        self._set_drag(self._accept_copy(e))

    def dragMoveEvent(self, e):  # noqa: N802
        self._accept_copy(e)                # the keys can change on the way, and then so does what is proposed

    def dragLeaveEvent(self, _e):  # noqa: N802
        self._set_drag(False)

    def dropEvent(self, e):  # noqa: N802
        self._set_drag(False)
        if self._accept_copy(e):
            paths, others = [], []
            for url in e.mimeData().urls():
                if url.isLocalFile() and url.toLocalFile():
                    paths.append(url.toLocalFile())
                else:                       # without what can carry a password or a token
                    others.append(f"{url.scheme()}:{'//' * bool(url.host())}{url.host()}{url.path()}")
            self.dropped.emit(paths, others)

    def paintEvent(self, _e):  # noqa: N802
        t, a, k = theme.t, theme.accent, self._drag.now
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        width = 1.2 + 0.8 * k
        base = mix(t.line, t.muted, 0.45) if self.is_empty() else t.line
        pen = QPen(QColor(mix(base, a.mark, k)), width)
        if self.is_empty() or k > 0:
            pen.setDashPattern([5 / width, 4 / width])
            pen.setCapStyle(Qt.PenCapStyle.RoundCap)
        p.setPen(pen)
        p.setBrush(QColor(mix(t.panel, theme.tint(), 0.5 * k)))   # a large area: half the usual tint
        p.drawRoundedRect(QRectF(self.rect()).adjusted(1, 1, -1, -1), RADIUS + 2, RADIUS + 2)


class _RemoveButton(IconButton):
    """The "x" of a row. The next row takes the place of the one that goes, and the second half of a double click
    must not remove it as well."""
    _last = 0.0                     # when a row was last removed with one of them

    def __init__(self, label: str):
        super().__init__("close", label, 28)
        self.clicked.connect(self._note)

    def _note(self):
        _RemoveButton._last = time.monotonic()

    def mousePressEvent(self, e):  # noqa: N802
        if not too_soon(self._last):
            super().mousePressEvent(e)


class FileRow(QFrame):
    """One file or folder of the queue. While it waits or runs its second line is a path, shortened to fit;
    once it ends, that line is a message, and the row grows to show all of it."""
    removed = Signal(object)
    changed = Signal()

    KINDS = {"file": "file", "folder": "folder", "enc": "locked_file"}
    TEXTS = {"ready": "Ready", "running": "Working", "ok": "Done", "warning": "Done, see note", "error": "Failed",
             "partial": "Incomplete", "skipped": "Skipped", "cancelled": "Cancelled"}
    HEIGHT = 60

    def __init__(self, name: str, detail: str = "", kind: str = "file", path: str = "", parent=None):
        super().__init__(parent)
        self._name_text, self._first_detail, self._path = clean_text(name), detail, clean_text(path or name)
        self.state = "ready"
        self.kind = kind
        self._current = False
        self._kind_icon = Icon(self.KINDS.get(kind, "file"), 21, "muted", tile=36)
        self._name = ElidedText(name, "strong")
        self.info = ElidedText(detail, "small")
        self._bar = ThinProgress(3, self)       # sits on the divider of the row, so nothing moves when it appears
        self._bar.hide()
        self._icon = Icon("ready", 16, "muted")
        self.status = Text("", "small")
        self._remove = _RemoveButton(f"Remove {quoted(self._name_text)} from the list")
        self._remove.setFocusPolicy(Qt.FocusPolicy.NoFocus)     # Delete does it: one Tab stop per file is too many
        self._remove.clicked.connect(self.remove)

        mid = QVBoxLayout()
        mid.setSpacing(1)
        mid.addWidget(self._name)
        mid.addWidget(self.info)
        side = self._side = QWidget()
        side.setFixedHeight(36)                 # as tall as the icon: it stays next to the name in a tall row
        sl = QHBoxLayout(side)
        sl.setContentsMargins(0, 0, 0, 0)
        sl.setSpacing(6)
        for w in (self._icon, self.status, self._remove):
            sl.addWidget(w)
        lay = QHBoxLayout(self)
        lay.setContentsMargins(10, 9, 6, 12)
        lay.setSpacing(0)
        lay.addWidget(self._kind_icon, 0, Qt.AlignmentFlag.AlignTop)
        lay.addSpacing(12)
        lay.addLayout(mid, 1)
        lay.addSpacing(14)
        lay.addWidget(side, 0, Qt.AlignmentFlag.AlignTop)
        theme.changed.connect(self.update)
        self.set_state("ready")

    def set_state(self, state: str, text: str = "", fraction: float = 0.0, detail: str = ""):
        """States: the keys of TEXTS. An empty `detail` keeps the current one. It can have several lines, divided
        by \\n, so a name in it has to go through clean_text before."""
        before, self.state = self.state, state if state in self.TEXTS else "ready"
        self.status.setText(clean_text(text) or self.TEXTS[self.state])
        self._icon.set_icon(STATE_ICONS[self.state], self.state)
        self._bar.set_fraction(fraction)
        self._bar.set_state(self.state)
        self._bar.setVisible(self.state == "running")
        if self.state in ("ready", "running"):
            if detail:
                self.info.setText(detail)
        elif detail:
            self.info.set_lines(*detail.split("\n"))
        self.setToolTip(plain_tooltip("\n".join(x for x in (self._path, detail) if x)))
        set_label_state(self.status, self.state)
        self.update()
        if detail or self.state != before:      # not at every step of the progress: the whole list would be laid out
            self.changed.emit()

    def reset(self, text: str = ""):
        self.set_state("ready", text, detail=self._first_detail)
        self.setToolTip(plain_tooltip(self._path))

    def set_busy(self, busy: bool):
        self._remove.setEnabled(not busy)

    def remove(self):
        if self._remove.isEnabled():
            self.removed.emit(self)

    def set_current(self, on: bool):
        """Marks the row the keyboard is on."""
        if on != self._current:
            self._current = on
            self.update()

    def spoken(self) -> str:
        return ". ".join(x.replace("\n", ". ") for x in (self._name_text, self.status.text(), self.info._full) if x)

    def height_for(self, width: int) -> int:
        if not self.info.wordWrap():
            return self.HEIGHT
        lay = self.layout()
        for each in (self._side.layout(), lay):     # without this they answer with the texts they had before
            each.activate()
        return max(self.HEIGHT, lay.totalHeightForWidth(width))

    def sizeHint(self):  # noqa: N802
        return QSize(super().sizeHint().width(), self.HEIGHT)

    def resizeEvent(self, e):  # noqa: N802
        super().resizeEvent(e)
        self._bar.setGeometry(58, self.height() - 3, self.width() - 68, 3)

    def paintEvent(self, _e):  # noqa: N802
        p = QPainter(self)
        if self.state != "running":
            p.fillRect(QRectF(58, self.height() - 2, self.width() - 68, 1), QColor(theme.t.line))
        if self._current:
            p.setRenderHint(QPainter.RenderHint.Antialiasing)
            p.setPen(QPen(QColor(theme.t.text), 2))
            p.drawRoundedRect(QRectF(self.rect()).adjusted(1, 1, -1, -4), 8, 8)


class FileList(QListWidget):
    """The rows of the queue. From the keyboard, the arrows move along them and Delete takes one off."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self._ring = False                       # whether to mark the current row, see _KeyFocus
        self.setAccessibleName("Files")
        self.setAccessibleDescription("Arrow keys move along the list. Delete removes an item from it.")
        self.setAcceptDrops(False)               # the zone around it takes them
        self.setSelectionMode(QAbstractItemView.SelectionMode.NoSelection)
        self.setVerticalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)
        self.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.setFocusPolicy(Qt.FocusPolicy.TabFocus)
        self.currentItemChanged.connect(lambda *_: self._mark())

    def add(self, row: FileRow) -> QListWidgetItem:
        item = QListWidgetItem()
        self.addItem(item)
        self._fit(item, row)
        self.setItemWidget(item, row)
        row.changed.connect(lambda: self._fit(item, row))
        return item

    def _rows(self):
        for i in range(self.count()):
            item = self.item(i)
            row = self.itemWidget(item)
            if row is not None:
                yield item, row

    def _fit(self, item: QListWidgetItem, row: FileRow):
        size = QSize(0, row.height_for(self.viewport().width()))
        if item.sizeHint() != size:
            item.setSizeHint(size)
        item.setData(Qt.ItemDataRole.AccessibleTextRole, row.spoken())

    def _mark(self):
        current = self.currentItem() if self._ring and self.hasFocus() else None
        for item, row in self._rows():
            row.set_current(item is current)

    def resizeEvent(self, e):  # noqa: N802
        super().resizeEvent(e)
        if e.size().width() != e.oldSize().width():
            for item, row in self._rows():
                self._fit(item, row)
            self.scheduleDelayedItemsLayout()       # or, made narrower, the rows would keep the width they had

    def focusInEvent(self, e):  # noqa: N802
        super().focusInEvent(e)
        if e.reason() != Qt.FocusReason.ActiveWindowFocusReason:
            self._ring = e.reason() in _KEYBOARD
        if self.currentRow() < 0:
            self.setCurrentRow(0)
        self._mark()

    def focusOutEvent(self, e):  # noqa: N802
        super().focusOutEvent(e)
        self._mark()

    def keyPressEvent(self, e):  # noqa: N802
        if not self._ring:                       # the first key shows where it is; it must not already remove it
            self._ring = True
            self._mark()
            if e.key() == Qt.Key.Key_Delete:
                return
        row = self.itemWidget(self.currentItem()) if self.currentItem() else None
        if e.key() == Qt.Key.Key_Delete and row is not None:
            row.remove()
        else:
            super().keyPressEvent(e)


# -- Collapsible section -------------------------------------------------------

class _SectionHeader(_KeyFocus, QPushButton):
    HEIGHT = 40

    def __init__(self, title: str, parent=None):
        super().__init__(title, parent)
        self.summary = ""
        self.turn = 0.0            # 0 closed, 1 open: the chevron follows it
        self.setCheckable(True)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self.setFixedHeight(self.HEIGHT)
        theme.changed.connect(self.update)

    def _title_width(self) -> int:
        return QFontMetrics(ui_font(BODY, QFont.Weight.DemiBold)).horizontalAdvance(self.text())

    def _below(self) -> int:
        """Height of the summary when it does not fit next to the title, so it goes under it; 0 if it fits."""
        fm = QFontMetrics(ui_font(SMALL))
        if not self.summary or fm.horizontalAdvance(self.summary) <= self.width() - 66 - self._title_width():
            return 0
        area = QRect(0, 0, max(40, self.width() - 52), 1000)
        return fm.boundingRect(area, int(Qt.TextFlag.TextWordWrap), self.summary).height()

    def fit(self):
        below = self._below()
        self.setFixedHeight(self.HEIGHT + (round((below + 2) * (1 - self.turn)) if below else 0))
        self.update()

    def resizeEvent(self, e):  # noqa: N802
        super().resizeEvent(e)
        self.fit()

    def sizeHint(self):  # noqa: N802
        return QSize(160, self.HEIGHT)

    minimumSizeHint = sizeHint

    def paintEvent(self, _e):  # noqa: N802
        t, on = theme.t, self.isEnabled()
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        if on and self.underMouse():
            p.setPen(Qt.PenStyle.NoPen)
            p.setBrush(QColor(t.raised))
            p.drawRoundedRect(QRectF(self.rect()).adjusted(1, 1, -1, -1), RADIUS, RADIUS)
        font = ui_font(BODY, QFont.Weight.DemiBold)
        p.setFont(font)
        p.setPen(QColor(t.text if on else t.disabled))
        title_w = self._title_width()
        p.drawText(QRect(14, 0, title_w + 4, self.HEIGHT), int(Qt.AlignmentFlag.AlignVCenter), self.text())
        if self.summary and self.turn < 1:
            font = ui_font(SMALL)
            p.setFont(font)
            color = QColor(t.muted if on else t.disabled)
            color.setAlphaF(1 - self.turn)
            p.setPen(color)
            below = self._below()
            if below:
                p.drawText(QRect(14, self.HEIGHT - 8, self.width() - 52, below),
                           int(Qt.AlignmentFlag.AlignLeft | Qt.TextFlag.TextWordWrap), self.summary)
            else:
                p.drawText(QRect(28 + title_w, 0, self.width() - 66 - title_w, self.HEIGHT),
                           int(Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignRight), self.summary)
        p.save()
        p.translate(self.width() - 21, self.HEIGHT / 2)
        p.rotate(90 * self.turn)
        paint_icon(p, "chevron", QRectF(-7, -7, 14, 14), t.muted if on else t.disabled, 2.2)
        p.restore()
        self._ring_radius = RADIUS
        self._paint_ring(p)


class CollapsibleSection(QFrame):
    """Options most people never touch. While closed, one line says what is set inside."""
    toggled = Signal(bool)

    def __init__(self, title: str, expanded: bool = False, parent=None):
        super().__init__(parent)
        self.setObjectName("card")
        self._header = _SectionHeader(title)
        self._clip = QWidget()          # grows and shrinks; the content inside keeps its real height
        self._clip.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        self.body = QVBoxLayout(self._clip)
        self.body.setContentsMargins(14, 2, 14, 14)
        self.body.setSpacing(7)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(0)
        lay.addWidget(self._header)
        lay.addWidget(self._clip)
        self._slide = _Slide(self, self._step, 1.0 if expanded else 0.0)
        self._slide.finished.connect(self._settle)
        self._header.setChecked(expanded)
        self._header.toggled.connect(self._toggle)
        self._settle()

    def is_expanded(self) -> bool:
        return self._header.isChecked()

    def set_expanded(self, on: bool):
        self._header.setChecked(on)

    def set_summary(self, text: str):
        self._header.summary = clean_text(text)
        self._describe()
        self._header.fit()

    def _describe(self):
        state = "Expanded" if self.is_expanded() else "Collapsed"
        self._header.setAccessibleDescription(". ".join(x for x in (state, self._header.summary) if x))

    def _toggle(self, on: bool):
        self._clip.setVisible(True)
        self._slide.go(1.0 if on else 0.0)
        if not self._slide.running():
            self._settle()
        self.toggled.emit(on)

    def _step(self, k: float):
        self._header.turn = k
        self._header.fit()
        width = max(1, self.width())
        full = self.body.heightForWidth(width) if self.body.hasHeightForWidth() else self.body.sizeHint().height()
        self._clip.setFixedHeight(round(full * k))

    def _settle(self):
        """At rest there is no fixed height, so the content can grow (a wrapped text, a new row)."""
        on = self.is_expanded()
        self._header.turn = 1.0 if on else 0.0
        self._clip.setMinimumHeight(0)
        self._clip.setMaximumHeight(16777215)
        self._clip.setVisible(on)            # hidden content cannot take the keyboard focus
        self._describe()
        self._header.fit()


# -- End of a job --------------------------------------------------------------

class _Words(QScrollArea):
    """The text of the banner. It asks for all the height it needs, and scrolls when it gets less."""
    LEAST = 54                      # about three lines

    def __init__(self, label: QLabel):
        super().__init__()
        self.full = 0
        self.setObjectName("words")
        self.setWidgetResizable(True)
        self.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.setWidget(label)

    def fit(self, width: int):
        self.full = 0 if self.isHidden() else self.widget().heightForWidth(width)
        self.setMaximumHeight(max(1, self.full))
        self.updateGeometry()

    def sizeHint(self):  # noqa: N802
        return QSize(100, self.full)

    def minimumSizeHint(self):  # noqa: N802
        return QSize(40, min(self.full, self.LEAST))

    def resizeEvent(self, e):  # noqa: N802
        super().resizeEvent(e)
        # A Tab stop only while there is something out of sight for the arrow keys to bring up.
        self.setFocusPolicy(Qt.FocusPolicy.TabFocus if self.height() < self.full else Qt.FocusPolicy.NoFocus)


class ResultBanner(QFrame):
    """How the job ended. Kinds: success, warning, error."""
    action = Signal()               # its button was pressed

    def __init__(self, parent=None):
        super().__init__(parent)
        self._kind = "success"
        self._tall = 0              # its height with the whole text in view
        self._icon = Icon("success", 24, "success")
        self._title = Text("", "strong", wrap=True)
        self._text = Text("", "", wrap=True)
        self._text.setAlignment(Qt.AlignmentFlag.AlignTop | Qt.AlignmentFlag.AlignLeft)
        self._words = _Words(self._text)
        self._button = Button("")
        self._button.clicked.connect(lambda: self.action.emit())
        self._close = IconButton("close", "Dismiss", 28)
        self._close.clicked.connect(self.hide)
        words = QVBoxLayout()
        words.setSpacing(3)
        words.addWidget(self._title)
        words.addWidget(self._words)
        self._mid = QBoxLayout(QBoxLayout.Direction.LeftToRight)
        self._mid.setSpacing(10)
        self._mid.addLayout(words, 1)
        self._mid.addWidget(self._button)
        lay = QHBoxLayout(self)
        lay.setContentsMargins(14, 10, 8, 10)
        lay.setSpacing(12)
        lay.addWidget(self._icon, 0, Qt.AlignmentFlag.AlignTop)
        lay.addLayout(self._mid, 1)
        lay.addWidget(self._close, 0, Qt.AlignmentFlag.AlignTop)
        theme.changed.connect(self.update)
        self.hide()

    def show_result(self, kind: str, title: str, lines=(), button: str = "", icon: str = ""):
        """Without a text for the button there is none."""
        self._kind = kind
        self._icon.set_icon(STATE_ICONS[self._kind], self._kind)
        title, lines = clean_text(title), [clean_text(x) for x in lines if x]
        self._title.setText(breakable(title))
        self._text.setText(breakable("\n".join(lines)))
        self._words.setVisible(bool(lines))
        self._words.verticalScrollBar().setValue(0)
        # Beside a long text the button would leave it a narrow column.
        long = sum(map(len, lines)) > 110
        self._mid.setDirection(QBoxLayout.Direction.TopToBottom if long else QBoxLayout.Direction.LeftToRight)
        self._mid.setAlignment(self._button, Qt.AlignmentFlag.AlignLeft if long else Qt.AlignmentFlag.AlignVCenter)
        self._button.setText(button)
        self._button.set_icon(icon)
        self._button.setVisible(bool(button))
        self.setAccessibleName(" ".join([title + ".", *lines]))
        self._words.setAccessibleName(" ".join(lines))
        self.show()
        self._fit()
        self.update()
        QAccessible.updateAccessibility(QAccessibleEvent(self, QAccessible.Event.Alert))

    def _fit(self):
        """Works out both heights at this width: with the whole text, and with as little of it as can be."""
        lay = self.layout()
        edge = lay.contentsMargins()
        width = (self.width() - edge.left() - edge.right() - self._icon.width() - self._close.width()
                 - 2 * lay.spacing())
        if not self._button.isHidden() and self._mid.direction() == QBoxLayout.Direction.LeftToRight:
            width -= self._button.sizeHint().width() + self._mid.spacing()
        self._words.fit(max(60, width))
        lay.activate()
        self._tall = lay.totalHeightForWidth(self.width())
        self.updateGeometry()

    def hasHeightForWidth(self):  # noqa: N802
        return False                # or the window would have to give it its full height

    def sizeHint(self):  # noqa: N802
        return QSize(300, self._tall)

    def minimumSizeHint(self):  # noqa: N802
        return QSize(200, self._tall - self._words.full + self._words.minimumSizeHint().height())

    def resizeEvent(self, e):  # noqa: N802
        super().resizeEvent(e)
        if e.size().width() != e.oldSize().width():
            self._fit()

    def paintEvent(self, _e):  # noqa: N802
        color = theme.state_color(self._kind)
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setPen(QPen(QColor(mix(theme.t.panel, color, 0.55)), 1))
        p.setBrush(QColor(theme.tint(color, 0.09)))
        p.drawRoundedRect(QRectF(self.rect()).adjusted(0.5, 0.5, -0.5, -0.5), RADIUS, RADIUS)


# -- Questions -----------------------------------------------------------------

def fit_dialog(dialog: QDialog, width: int):
    """Fixed width, and the height its wrapped texts need at that width."""
    lay = dialog.layout()
    lay.activate()
    dialog.setFixedSize(width, lay.totalHeightForWidth(width) if lay.hasHeightForWidth() else lay.sizeHint().height())


class ConfirmDialog(QDialog):
    """A question with one way forward. Going back is the default: Enter, Escape and closing it all mean no. The way
    forward waits a moment: it can be where the button of the question before was.
    With `tick`, the way forward stays locked until that box is ticked."""

    def __init__(self, title: str, text: str, detail: str, go: str, back: str = "Cancel", danger: bool = False,
                 tick: str = "", parent=None):
        super().__init__(parent)
        self.setWindowTitle(title)
        self.setAccessibleDescription(f"{text} {detail}")
        self.setModal(True)
        self.go = TurnButton(go, "danger" if danger else "")
        self.back = Button(back, "primary")
        for b in (self.go, self.back):
            b.setMinimumWidth(130)
            b.setAutoDefault(False)
        self.back.setDefault(True)
        self.go.clicked.connect(self.accept)
        self.back.clicked.connect(self.reject)
        words = QVBoxLayout()
        words.setSpacing(8)
        words.addWidget(Text(title, "large", wrap=True))
        words.addWidget(Text(text, "strong", wrap=True))
        words.addWidget(Text(detail, "muted", wrap=True))
        self.tick = CheckBox(tick, wrap=True) if tick else None
        if self.tick is not None:
            self.go.setEnabled(False)
            self.tick.toggled.connect(self.go.setEnabled)
            words.addSpacing(4)
            words.addWidget(self.tick)
        top = QHBoxLayout()
        top.setSpacing(16)
        top.addWidget(Icon("warning", 26, "warn", tile=48), 0, Qt.AlignmentFlag.AlignTop)
        top.addLayout(words, 1)
        row = QHBoxLayout()
        row.setSpacing(10)
        row.addStretch(1)
        row.addWidget(self.go)
        row.addWidget(self.back)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(22, 20, 22, 20)
        lay.setSpacing(20)
        lay.addLayout(top)
        lay.addLayout(row)
        fit_dialog(self, 520)
        self.back.setFocus()

    def ask(self) -> bool:
        return self.exec() == QDialog.DialogCode.Accepted


# -- The file chooser of Qt -----------------------------------------------------

class _NoDrops(QObject):
    """Keeps files from being dragged into the file chooser that Qt draws itself, or out of it."""
    DROPS = (QEvent.Type.DragEnter, QEvent.Type.DragMove, QEvent.Type.Drop)

    def eventFilter(self, obj, e):  # noqa: N802
        kind = e.type()
        if kind in self.DROPS and isinstance(obj, QWidget) and isinstance(obj.window(), QFileDialog):
            e.ignore()          # here and not in each widget: the one to type the name of a new folder comes later
            return True
        if kind == QEvent.Type.Show and isinstance(obj, QFileDialog):
            for view in obj.findChildren(QAbstractItemView):        # none if the chooser is the one of the system
                view.setDragEnabled(False)
        return False


@contextmanager
def no_drops_in_choosers():
    """While a chooser is open. Where the system has none (some Linux desktops) Qt draws its own, and there a file
    dropped on a folder, or on the field for the name, can be moved. Creating a folder still works."""
    guard, app = _NoDrops(), QApplication.instance()
    app.installEventFilter(guard)
    try:
        yield
    finally:
        app.removeEventFilter(guard)
