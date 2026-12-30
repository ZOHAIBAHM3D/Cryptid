"""
Cryptid - desktop app to encrypt / decrypt files and folders before they are uploaded or shared.

Run:   python cryptid_gui.py [--encrypt | --decrypt] [PATH...]
Build: build_exe.bat   (creates dist\\Cryptid\\Cryptid.exe)

The look (colours, icons, widgets) lives in cryptid_ui.py, and how several launches end in one window in
cryptid_handover.py; here is what the window does.
"""

from __future__ import annotations

import errno
import hashlib
import os
import struct
import sys
import threading
import time
from typing import NamedTuple

from cryptography.exceptions import InvalidTag
from PySide6.QtCore import QEvent, QMimeData, QPoint, QRectF, QSettings, QSize, Qt, QThread, QTimer, QUrl, Signal
from PySide6.QtGui import (
    QAccessible, QAccessibleEvent, QActionGroup, QClipboard, QColor, QDesktopServices, QGuiApplication, QIcon,
    QKeySequence, QPainter, QPen, QTextCursor,
)
from PySide6.QtWidgets import (
    QApplication, QDialog, QFileDialog, QFrame, QGridLayout, QHBoxLayout, QLineEdit, QListWidgetItem, QMenu,
    QPlainTextEdit, QScrollArea, QSizePolicy, QToolButton, QVBoxLayout, QWidget,
)

import cryptid_core as core
import cryptid_handover as handover
import cryptid_ui as ui
from cryptid_core import quoted
from cryptid_ui import clean_text

APP_NAME = "Cryptid"
# Next to this file, or where the built program unpacks its data. The .ico has every small size drawn on its own.
LOGO = os.path.join(getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__))),
                    "cryptid.ico" if sys.platform.startswith("win") else "cryptid.png")
TRASH_NAME = "Recycle Bin" if sys.platform.startswith("win") else "Trash"
OPEN_MUTEX = "Cryptid.Open"     # installer.iss looks for this name: change it in both, or in none

THEMES = (("dark", "Dark"), ("light", "Light"), ("system", "Follow the system"))

# What the window says about each level of core.LEVELS: the line of its card, and roughly what it costs.
LEVEL_TEXTS = {
    "light": ("Good for quick or temporary sharing.", "almost instant"),
    "strong": ("For everyday files.", "a fraction of a second per file"),
    "max": ("For anything that matters.", "about one second per file"),
}
LEVEL_NOTE = ("Times are for a recent computer; a whole folder waits only once. All three use the same AES-256 "
              "encryption: the level is how hard it is to guess your password. A long password matters more.")
STRONG_BITS, FULL_BITS = 70, 80     # from here on a password is "Strong", and the meter is full
# Why something is not added, when the other mode is the one for it.
_ENCRYPTED, _NOT_OURS = "already encrypted", "not an encrypted file from this app"
_NONE_INSIDE = "no encrypted file from this app inside"
_NOT_SHOWN = "something not shown here, as it could be a password"     # instead of what was typed


def _name(path: str) -> str:
    """The last part of a path, safe to show."""
    return clean_text(os.path.basename(path.rstrip("\\/")) or path)


def _short(name: str, limit: int) -> str:
    """Shortened in the middle: the end of a name says what kind of file it is."""
    name, end = clean_text(name), limit // 2
    return name if len(name) <= limit else name[:limit - 1 - end] + "…" + name[-end:]


def _why_not(path: str) -> str:
    """Why something cannot be added to the list."""
    try:
        st = os.lstat(path)
    except ValueError:
        return "not a valid path"
    except OSError as e:
        if e.errno == errno.ENAMETOOLONG or getattr(e, "winerror", 0) == 206:
            return "the path is too long"
        if not isinstance(e, (FileNotFoundError, NotADirectoryError)):
            return "could not be read"
        # Windows only says that it did not find it, also when the path is longer than it accepts.
        too_long = os.name == "nt" and len(path) > 259
        return "the path is too long, or it does not exist" if too_long else "it does not exist"
    if not os.path.exists(path):
        return "a link that leads nowhere" if core.is_link(path, st) else "could not be read"
    if not os.path.isfile(path):
        return "a special file, not a normal one"
    try:
        core.read_magic(path)
    except OSError:
        return "could not be read"
    return _NOT_OURS


def _count(n: int, noun: str = "item") -> str:
    return f"{n} {noun}{'s' if n != 1 else ''}"


def _key(path: str) -> str:
    """The same for every way of writing one path (capitals do not count on Windows)."""
    return os.path.normcase(path)


# -- What the person has to know -----------------------------------------------
# Result.warnings are told apart by their Note.kind, never by their text: it carries names somebody else chose. These
# kinds only add detail to something already said, so they stay in Details. Any other is shown, also one without a kind,
# or with one the engine starts to use in the future.
_DETAILS_ONLY = {"wipe caveat", "not removed", "key file unused", "more"}
_ABOUT_THE_ORIGINAL = {"erased", "partly removed", "unconfirmed", "vanished", "original kept"}
# The kinds of the notes that the window writes itself.
_STOPPED, _GONE_NOTE, _DIED = "finished when stopped", "original gone", "ended unexpectedly"
_LEFT_BEHIND, _EARLIER_NOTE = "left behind", "earlier result"
# When there is not room for all, what cannot be undone goes first.
_GRAVEST = ("erased", "partly removed", "unconfirmed", "vanished", "changed", "left out", "inside", "after the end",
            "not replaced", "replaced unconfirmed", _LEFT_BEHIND, _EARLIER_NOTE, "damaged", _STOPPED, "cut short",
            "original kept", "not marked", "key file altered", "secret inside", "replaced")
# What was asked for: the engine does not write a note about these.
_GONE = {"trashed", "deleted", "wiped"}
# So a job that was finished when it was stopped says it here. The banner says the same of all the items together.
_AFTER_STOP = {"kept": "The original was kept.", "trashed": f"The original was moved to the {TRASH_NAME}.",
               "deleted": "The original was deleted: the encrypted file is the only copy.",
               "wiped": "The original was overwritten and deleted: the encrypted file is the only copy.",
               "unknown": "It is not known what is left of the original."}
# The same in the first line of a row.
_TAGS = {"trashed": f"original moved to the {TRASH_NAME}",
         "deleted": "original deleted: the encrypted file is the only copy",
         "wiped": "original overwritten and deleted: the encrypted file is the only copy",
         "partly removed": "original only partly removed", "rest gone": "nothing is left of the original",
         "unconfirmed": f"original gone, not confirmed in the {TRASH_NAME}", "vanished": "original already gone",
         "part vanished": "part of the original already gone", "unknown": "not known what is left of the original"}
# And of the result that was there before the same item was added again. The others always have a note like this.
_EARLIER = {"deleted": "It is the only copy of what was removed.", "wiped": "It is the only copy of what was removed.",
            "trashed": f"What was removed is in the {TRASH_NAME}: once that is emptied, this is the only copy.",
            "vanished": "It may be the only copy of what is gone.",
            "part vanished": "It may be the only copy of what is gone.",
            "unknown": "It is not known what is left of its original, so it may be the only copy."}
# Of an encrypted file that was replaced, and is in the bin.
_ONLY_COPY = "It may be the only copy of what it holds: check that before you empty it."

# What became of the originals (see _fate) -> what the banner says of one, and of several.
_FATES = {
    "partly removed": ("The original was only partly removed: its encrypted file is the only copy of what is gone.",
                       "{} originals were only partly removed: their encrypted files are the only copies of what is "
                       "gone."),
    "rest gone": ("Part of the original was removed, and somebody else took the rest: nothing is left of it, and its "
                  "encrypted file may be the only copy.",
                  "{} originals were removed in part, and somebody else took the rest: nothing is left of them, and "
                  "their encrypted files may be the only copies."),
    "unknown": ("It is not known what is left of the original: its encrypted file may be the only copy.",
                "It is not known what is left of {} originals: their encrypted files may be the only copies."),
    "unconfirmed": (f"The original is gone, and it could not be confirmed that it is in the {TRASH_NAME}: its "
                    "encrypted file may be the only copy.",
                    f"{{}} originals are gone, and it could not be confirmed that they are in the {TRASH_NAME}: their "
                    "encrypted files may be the only copies."),
    "vanished": ("The original was already gone when it was going to be removed: its encrypted file may be the only "
                 "copy.",
                 "{} originals were already gone when they were going to be removed: their encrypted files may be the "
                 "only copies."),
    "part vanished": ("Part of the original was already gone when it was going to be removed: its encrypted file may "
                      "be the only copy of that part.",
                      "Part of {} originals was already gone when they were going to be removed: their encrypted files "
                      "may be the only copies of what is gone."),
    "deleted": ("The original was deleted: its encrypted file is the only copy.",
                "{} originals were deleted: their encrypted files are the only copies."),
    "wiped": ("The original was overwritten and deleted: its encrypted file is the only copy. On SSDs and in synced "
              "folders old copies can remain.",
              "{} originals were overwritten and deleted: their encrypted files are the only copies. On SSDs and in "
              "synced folders old copies can remain."),
    "trashed": (f"The original was moved to the {TRASH_NAME}.", f"{{}} originals were moved to the {TRASH_NAME}."),
}


def _fate(r: core.Result) -> str:
    """Result.original, or what puts it in doubt. "unconfirmed": it left its place, but nobody knows if it is in the
    bin. The others are about what somebody else had taken before (see Result.taken). "vanished": all of it, and
    nothing was removed here. "part vanished": a part, and the rest is there. "rest gone": what was not removed here."""
    if r.original == "trashed" and r.unconfirmed:
        return "unconfirmed"
    if r.original == "partly removed" and r.taken == "all":
        return "rest gone"
    if r.original == "kept" and r.taken:
        return "vanished" if r.taken == "all" else "part vanished"
    return r.original


def _took_its_place(r: core.Result) -> bool:
    """It has the name of the file that was there, and that one is in the bin: what was asked for, nothing to check."""
    return bool(r.replaced) and not r.replaced_unconfirmed and r.output == r.replaced


def _kind(note: str) -> str:
    return getattr(note, "kind", "")


def _clean_note(note: str) -> core.Note:
    """Safe to show, and still with its kind: any other copy of a Note is a plain text."""
    return core.Note(clean_text(note), _kind(note))


def _gravity(note: str) -> int:
    kind = _kind(note)
    return _GRAVEST.index(kind) if kind in _GRAVEST else len(_GRAVEST)


def notes_from(r: core.Result) -> list:
    """What the row and the banner say about a finished job, besides that it finished. Details has it all."""
    notes, links, fate = [], False, _fate(r)
    for w in map(_clean_note, r.warnings):
        if w.kind in _DETAILS_ONLY or w.kind == "replaced" and _took_its_place(r):      # the row says that one apart
            continue
        if w.kind == "left out":
            links = True            # one line each, up to ten: here only that there are some
            continue
        if w.kind == "vanished" and fate in ("vanished", "part vanished"):
            w = core.Note(f"{w.rstrip('.')}. The encrypted file may be the only copy of what is gone: keep it.", w.kind)
        notes.append(w)
    if links:
        notes.append(core.Note("Some links or special files are not in the encrypted file (see Details).", "left out"))
    if r.interrupted:
        output = clean_text(quoted(r.output))
        notes.append(core.Note("The encrypted file was already finished when you stopped"
                               + ("." if any(output in n for n in notes) else f": {output}"), _STOPPED))
        if not any(n.kind in _ABOUT_THE_ORIGINAL for n in notes):
            notes.append(core.Note(_AFTER_STOP.get(fate, _AFTER_STOP["unknown"]), "" if fate == "kept" else _GONE_NOTE))
    return sorted(notes, key=_gravity)


class Job:
    """One item of the list and, once it was worked on, what came of it."""

    def __init__(self, path: str, item: QListWidgetItem, row: ui.FileRow):
        self.path, self.item, self.row = path, item, row
        self.needs_key: bool | None = None      # whether it needs a key file; None: nobody has looked yet
        self.forget()

    def forget(self):
        self.notes: list = []       # what the person has to know about it, each one a core.Note or a plain text
        self.original = ""          # what became of the original, see _fate; empty: nothing was done to it
        self.output = ""            # the result
        self.out_dir = ""           # the folder chosen for it; empty: next to the original
        self.stopped = False        # it was finished although the job was asked to stop
        self.replaced = False       # the result took the place of a file, which is in the bin
        self.replaced_encrypted = False     # see core.Result

    def finished(self) -> bool:
        """Then trying again leaves it alone, and it keeps what it says."""
        return self.row.state in ("ok", "warning", "partial")

    def set_apart(self):
        """The same item was added again, in a new row. What is gone of its original is only in this result, so this
        row stays, and says where that is."""
        lines = [self.row.info._full]
        note = core.Note(clean_text(f"Earlier result: {quoted(self.output)}. {_EARLIER.get(self.original, '')}"),
                         _EARLIER_NOTE)
        if self.original in _EARLIER and note not in self.notes:
            self.notes.append(note)
            lines.append(note)
        self.row.set_state("warning", "Earlier result", 1.0, "\n".join(lines))


def _count_states(jobs: list) -> tuple:
    """What the rows say: done, failed, skipped, cancelled, partly recovered, finished although stopped."""
    states = ["stopped" if j.stopped else j.row.state for j in jobs]
    return tuple(sum(s in kind for s in states) for kind in (("ok", "warning"), ("error",), ("skipped",),
                                                             ("cancelled",), ("partial",), ("stopped",)))


# -- Worker thread -------------------------------------------------------------

class Worker(QThread):
    row_update = Signal(int, str, float, str, str)   # index, state, fraction, status, detail (its names are clean)
    # Index, what the person has to know; before its last row_update. An object: Qt would make a list of plain texts out
    # of a list of core.Note, and their kind would be lost on the way.
    notes = Signal(int, object)
    result = Signal(int, object)     # index, core.Result; Linux has names that are not text, and a str would change them
    log = Signal(str)
    summary = Signal(int, int)                       # it has ended: how many have a result, and how many failed

    def __init__(self, mode, paths, password, out_dir, opts, overwrite, known_ext=(core.DEFAULT_EXTENSION,),
                 keyfile=None, salvage=False, run_paths: core.RunPaths | None = None):
        super().__init__()
        # What "Replace it" must leave alone, and which folder is the one to save to.
        self.run_paths = run_paths or core.RunPaths(paths, folder=out_dir or None)
        self.keyfile = keyfile
        self.salvage = salvage      # decrypt: keep the readable part of a damaged file
        self.mode, self.paths, self.password = mode, paths, password
        self.out_dir, self.opts, self.overwrite = out_dir, opts, overwrite
        self.known_ext = tuple(known_ext)
        self.cancel = threading.Event()

    def _describe(self, r: core.Result) -> str:
        """The first line of a finished row."""
        if self.mode == "encrypt":
            parts = [f"{core.size_str(r.in_size)} → {core.size_str(r.out_size)}", quoted(_name(r.output))]
            if self.opts.hide_name:
                parts.append("name hidden")
            if self.opts.keyfile:
                parts.append("password + key file")
            tag = _TAGS.get(_fate(r))
            if tag and not r.interrupted:       # then a note says it
                parts.append(tag)
        elif self.mode == "verify":
            parts = ["All data intact"] + ([_count(r.files, "file")] if r.is_folder else []) + [core.size_str(r.out_size)]
            if r.names:             # what is inside: the only way to tell files with hidden names apart
                parts.append("contains " + ", ".join(quoted(_short(n, 120)) for n in r.names[:2])
                             + (", …" if len(r.names) > 2 else ""))
        else:
            parts = ["Damaged: only part was recovered" if r.partial else "Restored", quoted(_name(r.output))]
        return "  ·  ".join(parts)

    def _not_done(self, i: int, state: str, said: str, why: str = "", hooks: core.Hooks | None = None):
        """An item without a result. With `hooks`, also what its job could not take away, and what an earlier Cryptid
        left in the folder: a job that ends well has that one among its warnings, so here nobody else would say it."""
        name, left, more = quoted(_name(self.paths[i])), hooks.left if hooks is not None else [], []
        # The error of a full disk ends with whether something stayed behind. The notes say that here, once.
        for end in ("Nothing was left behind.",
                    *(f"Something unfinished could not be removed: {quoted(path)}" for path in left)):
            why = why.removesuffix(end).rstrip()
        why = clean_text(why)
        if hooks is not None:
            readable = " and may hold readable data" if self.mode == "decrypt" else ""
            more = [_clean_note(core.Note(f"Something unfinished could not be removed{readable}. Look for it and "
                                          f"delete it: {quoted(path)}", _LEFT_BEHIND)) for path in left]
            found = [_clean_note(note) for note in self.run_paths.take_notes()]
            for note in found:                                  # the engine logs the others itself
                self.log.emit(f"Warning ({name}): {note}")
            self.log.emit(f"{said}: {name}" + (f" ({why})" if state == "skipped" else f": {why}" if why else ""))
            more += found
        notes = [why] * bool(why) + more
        if notes:
            self.notes.emit(i, notes)
        self.row_update.emit(i, state, 0.0, f"{said}, see note" if more and not why else said, "\n".join(notes))

    def run(self):
        done = failed = bad_pw_streak = 0
        lost, run = "", self.run_paths
        for i, path in enumerate(self.paths):
            name = quoted(_name(path))
            if self.cancel.is_set():
                self._not_done(i, "cancelled", "Cancelled")
                continue
            if self.mode in ("decrypt", "verify") and not done and bad_pw_streak >= 3:
                self._not_done(i, "skipped", "Not tried",
                               "Stopped: 3 files before this one did not open with this password.")
                continue

            def on_progress(frac, stage, i=i):
                no_pct = stage in ("Deriving key", "Tuning key settings", "Reading", "Removing original")
                text = stage if no_pct else f"{stage} {int(frac * 100)}%"
                self.row_update.emit(i, "running", frac, text, "")

            hooks = core.Hooks(self.cancel, on_progress, self.log.emit)
            try:
                if lost:                    # and then not the rest either, even if it comes back
                    raise core.WrongFolder(lost)
                if self.out_dir:
                    run.check_folder(self.out_dir)
                self.row_update.emit(i, "running", 0.0, "Starting", "")
                if self.mode == "encrypt":
                    r = core.encrypt_path(path, self.out_dir, self.password, self.opts, hooks, run=run)
                elif self.mode == "verify":
                    r = core.verify_path(path, self.password, hooks, keyfile=self.keyfile)
                else:
                    r = core.decrypt_path(path, self.out_dir, self.password, self.overwrite, hooks, self.known_ext,
                                          keyfile=self.keyfile, salvage=self.salvage, run=run)
                detail, notes, replaced = self._describe(r), notes_from(r), _took_its_place(r)
                for w in r.warnings:
                    self.log.emit(f"Warning ({name}): {w}")
                if self.mode == "verify":
                    self.log.emit(f"Verified: {name} ({detail})")
                else:
                    self.log.emit(f"Done: {name} → {quoted(r.output)}")
                self.result.emit(i, r)
                if notes:
                    self.notes.emit(i, notes)
                if replaced:
                    detail += "\nReplaced the file that was already there. " + (
                        f"The old encrypted file is in the {TRASH_NAME}. {_ONLY_COPY}" if r.replaced_encrypted else
                        f"The old one is in the {TRASH_NAME}, and can still be read there until you empty it.")
                detail = "\n".join([detail, *notes])
                if r.partial:
                    self.row_update.emit(i, "partial", 1.0, "Incomplete", detail)
                elif r.interrupted:
                    self.row_update.emit(i, "warning", 1.0, "Finished, see note", detail)
                else:
                    said = "Verified" if self.mode == "verify" else "Done"
                    if notes:
                        self.row_update.emit(i, "warning", 1.0, f"{said}, see note", detail)
                    else:
                        self.row_update.emit(i, "ok", 1.0, said, detail)
                done += 1
                bad_pw_streak = 0
            except core.Cancelled:
                self._not_done(i, "cancelled", "Cancelled", hooks=hooks)
            except core.Skipped as e:
                self._not_done(i, "skipped", "Skipped", str(e), hooks)
            except core.WrongFolder as e:
                lost = str(e) if self.out_dir else ""       # next to the originals, each one has its own folder
                self._not_done(i, "error", "Not done", str(e), hooks)
                failed += 1
            except (core.LimitExceeded, core.FormatError) as e:
                self._not_done(i, "error", "Stopped", str(e), hooks)
                failed += 1
            except InvalidTag:
                key = " or wrong key file" if core.file_needs_keyfile(path) else ""
                self._not_done(i, "error", "Failed",
                               f"Wrong password{key}, or the file is damaged or was modified.", hooks)
                failed += 1
                bad_pw_streak += 1
            except Exception as e:  # noqa: BLE001
                self._not_done(i, "error", "Failed", str(e) or type(e).__name__, hooks)
                failed += 1
        self.password = ""
        self.summary.emit(done, failed)


# -- Create a key file ---------------------------------------------------------

class EntropyPad(QFrame):
    """Move the mouse over it: every movement feeds the random pool (like KeePass)."""

    def __init__(self, dialog):
        super().__init__()
        self._dlg = dialog
        self.setMouseTracking(True)
        self.setMinimumHeight(170)
        self.setCursor(Qt.CursorShape.CrossCursor)
        self._trail: list = []
        self._last = None

    def mouseMoveEvent(self, e):
        pos = e.position().toPoint()
        if self._last is None or abs(pos.x() - self._last.x()) + abs(pos.y() - self._last.y()) >= 4:
            self._last = QPoint(pos)
            self._dlg.add_sample(struct.pack(">iiQ", pos.x(), pos.y(), time.perf_counter_ns()), 1)
            self._trail.append(QPoint(pos))
            del self._trail[:-70]
            self.update()
        super().mouseMoveEvent(e)

    def paintEvent(self, _e):
        t, accent = ui.theme.t, ui.theme.accent
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        pen = QPen(QColor(accent.mark), 1.4)
        pen.setDashPattern([4, 3])
        p.setPen(pen)
        p.setBrush(QColor(t.panel))
        p.drawRoundedRect(QRectF(self.rect()).adjusted(1, 1, -1, -1), ui.RADIUS, ui.RADIUS)
        if not self._trail:
            p.setPen(QColor(t.muted))
            p.drawText(self.rect(), int(Qt.AlignmentFlag.AlignCenter), "Move the mouse around in here")
        p.setPen(Qt.PenStyle.NoPen)
        n = len(self._trail)
        for i, pt in enumerate(self._trail):
            col = QColor(accent.mark)
            col.setAlpha(int(25 + 200 * (i + 1) / n))
            p.setBrush(col)
            r = 2 + 4.0 * (i + 1) / n
            p.drawEllipse(QRectF(pt.x() - r, pt.y() - r, 2 * r, 2 * r))


class TypingEdit(QLineEdit):
    """Type anything: which keys and exactly when feeds the random pool."""

    def __init__(self, dialog):
        super().__init__()
        self.setAcceptDrops(False)      # see PasswordEdit
        self._dlg = dialog

    def keyPressEvent(self, e):
        self._dlg.add_sample(struct.pack(">iQ", e.key(), time.perf_counter_ns()) + e.text().encode("utf-8", "replace"), 6)
        super().keyPressEvent(e)


class _Dialog(QDialog):
    """In these dialogs a button with the focus answers to its own Enter. Qt gives it to the default button instead,
    unless they are "auto default", and then the Enter of a text field would press one too."""

    def keyPressEvent(self, e):  # noqa: N802
        button = self.focusWidget()
        if e.key() not in (Qt.Key.Key_Return, Qt.Key.Key_Enter) or not isinstance(button, ui.Button):
            super().keyPressEvent(e)
        elif not e.isAutoRepeat():      # a key that is held down presses it once
            button.click()


class KeyfileDialog(_Dialog):
    """Creates a unique key file. The OS random generator is always the base; what the user
    does here (mouse, keyboard) is mixed in on top, as in KeePass."""

    NEEDED = 1680         # points (4 x 420): a mouse movement is worth 1, a key press 6
    WIDTH = 560

    def __init__(self, parent=None, start_dir: str = ""):
        super().__init__(parent)
        self.setWindowTitle("Create a key file")
        self.setModal(True)
        self._pool = hashlib.sha512(b"Cryptid-pad\x01" + os.urandom(32))
        self.points = 0
        self.start_dir = start_dir if os.path.isdir(start_dir or "") else os.path.expanduser("~")
        self.path = ""
        self.key_id = ""

        lay = QVBoxLayout(self)
        lay.setContentsMargins(22, 20, 22, 20)
        lay.setSpacing(14)
        self.icon = ui.Icon("key", 26, "accent", tile=48)
        self.title = ui.Text("Create a key file", "large", wrap=True)
        self.intro = ui.Text(
            "A second secret next to your password: to open the files you will need both. Make it unique by moving "
            "the mouse over the area below, or typing random characters, until the bar is full.", "muted", wrap=True)
        words = QVBoxLayout()
        words.setSpacing(6)
        words.addWidget(self.title)
        words.addWidget(self.intro)
        head = QHBoxLayout()
        head.setSpacing(16)
        head.addWidget(self.icon, 0, Qt.AlignmentFlag.AlignTop)
        head.addLayout(words, 1)
        lay.addLayout(head)
        self.pad = EntropyPad(self)
        lay.addWidget(self.pad, 1)
        self.typing = TypingEdit(self)
        self.typing.setPlaceholderText("Or type random characters here")
        self.typing.setAccessibleName("Random characters")
        lay.addWidget(self.typing)
        self.bar = ui.ThinProgress(6)
        self.bar.setRange(0, self.NEEDED)
        self.bar.setValue(0)
        self.bar.setAccessibleName("Randomness collected")
        lay.addWidget(self.bar)
        self.msg = ui.ElidedText("", "muted")
        lay.addWidget(self.msg)
        self.cancel_btn = ui.Button("Cancel")
        self.cancel_btn.clicked.connect(self.reject)
        self.backup_btn = ui.Button("Save a backup copy…", icon="copy")
        self.backup_btn.setVisible(False)
        self.backup_btn.clicked.connect(self.save_backup)
        self.create_btn = ui.Button("Create key file…", "primary", "key")
        self.create_btn.setEnabled(False)
        self.create_btn.clicked.connect(self.on_create)
        self.use_btn = ui.Button("Use it", "primary", "check")
        self.use_btn.setVisible(False)
        self.use_btn.clicked.connect(self.accept)
        for b in (self.cancel_btn, self.backup_btn, self.create_btn, self.use_btn):
            b.setAutoDefault(False)     # Enter in the typing field must not press one
        row = QHBoxLayout()
        row.setSpacing(10)
        row.addWidget(self.cancel_btn)
        row.addStretch(1)
        row.addWidget(self.backup_btn)
        row.addWidget(self.create_btn)
        row.addWidget(self.use_btn)
        lay.addSpacing(4)
        lay.addLayout(row)
        self._update_msg()
        self.typing.setFocus()

    def _say(self, *lines: str, error: bool = False):
        ui.set_label_state(self.msg, "error" if error else "")
        self.msg.set_lines(*lines)
        ui.fit_dialog(self, self.WIDTH)

    def add_sample(self, data: bytes, weight: int):
        if self.path:           # already created
            return
        self._pool.update(data)
        self.points += weight
        self.bar.setValue(min(self.points, self.NEEDED))
        self.create_btn.setEnabled(self.points >= self.NEEDED)
        self._update_msg()

    def _update_msg(self):
        if self.points >= self.NEEDED:
            self._say("Enough randomness collected. Now choose where to save the key file.")
        else:
            self._say(f"Collecting randomness… {min(100, self.points * 100 // self.NEEDED)}%. "
                      "The computer's own random generator is always used as well.")

    def entropy(self) -> bytes:
        return self._pool.digest()

    def on_create(self):
        start = os.path.join(self.start_dir, f"Cryptid.{core.KEYFILE_EXTENSION}")
        with ui.no_drops_in_choosers():
            path, _ = QFileDialog.getSaveFileName(
                self, "Save the key file", start, f"Cryptid key file (*.{core.KEYFILE_EXTENSION})")
        if path:
            self.create_at(path)

    def create_at(self, path: str):
        path = os.path.normpath(path)
        if not os.path.splitext(path)[1]:
            path += "." + core.KEYFILE_EXTENSION
        try:
            self.key_id = core.create_keyfile(path, self.entropy())
        except (OSError, ValueError) as e:
            self._say(str(e), error=True)
            return
        self.path = path
        for w in (self.pad, self.typing, self.bar, self.create_btn):
            w.setVisible(False)
        self.icon.set_icon("success", "ok")
        self.title.setText("The key file is ready")
        self.intro.setText("Make a backup copy now: if this file is lost, what it protects cannot be recovered. And keep "
                           "it somewhere else than your encrypted files (a USB stick, a password manager), "
                           "otherwise it protects nothing.")
        self.backup_btn.setVisible(True)
        self.use_btn.setVisible(True)
        self.use_btn.setDefault(True)
        self.use_btn.setFocus()
        self.cancel_btn.setText("Close")
        self._created = [f"Created: {quoted(path)}", f"Key ID: {self.key_id}"]
        self._say(*self._created)

    def save_backup(self):
        name = os.path.basename(self.path)
        with ui.no_drops_in_choosers():
            dest, _ = QFileDialog.getSaveFileName(
                self, "Save a backup copy somewhere else", os.path.join(os.path.dirname(self.path), "backup-" + name),
                f"Cryptid key file (*.{core.KEYFILE_EXTENSION})")
        if dest:
            self.copy_to(dest)

    def copy_to(self, dest: str):
        try:
            core.copy_keyfile(self.path, dest, self.key_id)
        except (OSError, ValueError) as e:
            self._say(*self._created, f"Could not save the backup: {getattr(e, 'strerror', '') or e}", error=True)
            return
        self._created.append(f"Backup saved: {quoted(dest)}")
        self._say(*self._created)


# -- Create a password ---------------------------------------------------------

# The choices of core.make_password, as they come. The window remembers others only while it is open.
PASSWORD_CHOICES = {"length": 24, "upper": True, "lower": True, "digits": True, "symbols": True, "no_lookalikes": True}
PASSWORD_TICKS = (("upper", "Capital letters (A-Z)"), ("lower", "Small letters (a-z)"), ("digits", "Numbers (0-9)"),
                  ("symbols", "Symbols (! # $ % ? …)"),
                  ("no_lookalikes", "Leave out characters that look alike (I, l, 1, O, 0…)"))


class PasswordDialog(_Dialog):
    """Makes a random password with the kinds of characters the person chooses, as in KeePass. Any change of a choice
    makes another one. The one on screen is only here: `chosen` hands it over, and it goes when this closes."""
    chosen = Signal(str)
    WIDTH = 560

    def __init__(self, choices: dict, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Create a password")
        self.setModal(True)
        words = QVBoxLayout()
        words.setSpacing(4)
        words.addWidget(ui.Text("Create a password", "large", wrap=True))
        words.addWidget(ui.Text("Made by the random generator of this computer. Save it in a password manager before you "
                                "encrypt: it cannot be recovered.", "muted", wrap=True))
        head = QHBoxLayout()
        head.setSpacing(16)
        head.addWidget(ui.Icon("lock", 26, "accent", tile=48), 0, Qt.AlignmentFlag.AlignTop)
        head.addLayout(words, 1)

        self.password = ui.PasswordText(core.MAX_PASSWORD_LEN)
        self.password.setAccessibleDescription("The new password")
        self.error = ui.Text("", "muted", wrap=True)        # why there is none, in the place it would have
        ui.set_label_state(self.error, "error")
        both = QGridLayout()
        both.addWidget(self.password, 0, 0)
        both.addWidget(self.error, 0, 0, Qt.AlignmentFlag.AlignTop)
        card = ui.Card(margin=12)
        card.body.addLayout(both)
        self.strength = ui.StrengthMeter()

        least, most = core.MIN_PASSWORD_LEN, core.MAX_PASSWORD_LEN
        self.length_slider, self.length_box = ui.Slider(least, most), ui.NumberBox(least, most)
        self.length_slider.setAccessibleName("Length")
        self.length_box.setAccessibleName("Length in characters")
        length = QHBoxLayout()
        length.setSpacing(12)
        length.addWidget(ui.Text("Length"))
        length.addWidget(self.length_slider, 1)
        length.addWidget(self.length_box)
        self.ticks = {name: ui.CheckBox(text) for name, text in PASSWORD_TICKS}
        ticks = QGridLayout()
        ticks.setSpacing(6)
        for i, tick in enumerate(self.ticks.values()):      # two by two, and the long one below
            ticks.addWidget(tick, i // 2, i % 2, 1, 2 if i == len(self.ticks) - 1 else 1)

        self.cancel_btn = ui.Button("Cancel")
        self.again_btn = ui.Button("Make another", icon="refresh")
        self.use_btn = ui.TurnButton("Use this password", "primary", "check")      # Enter may still be down
        self.cancel_btn.clicked.connect(self.reject)
        self.again_btn.clicked.connect(self.make)
        self.use_btn.clicked.connect(self.accept)
        row = QHBoxLayout()
        row.setSpacing(10)
        for b in (self.cancel_btn, self.again_btn, self.use_btn):
            b.setAutoDefault(False)
            row.addWidget(b)
        row.insertStretch(1, 1)
        self.use_btn.setDefault(True)

        lay = QVBoxLayout(self)
        lay.setContentsMargins(22, 20, 22, 20)
        lay.setSpacing(12)
        lay.addLayout(head)
        lay.addWidget(card)
        lay.addWidget(self.strength)
        lay.addLayout(length)
        lay.addLayout(ticks)
        lay.addSpacing(2)
        lay.addLayout(row)

        self.length_box.setValue(choices["length"])
        self.length_slider.setValue(choices["length"])
        for name, tick in self.ticks.items():
            tick.setChecked(choices[name])
            tick.toggled.connect(self.make)
        self.length_slider.valueChanged.connect(self.length_box.setValue)
        self.length_box.valueChanged.connect(self.length_slider.setValue)
        self.length_box.valueChanged.connect(self.make)
        self.make()
        ui.fit_dialog(self, self.WIDTH)
        self.use_btn.setFocus()

    def choices(self) -> dict:
        return {"length": self.length_box.value(), **{name: tick.isChecked() for name, tick in self.ticks.items()}}

    def make(self, *_):
        choices = self.choices()
        try:
            password, why = core.make_password(**choices), ""
        except ValueError as e:
            password, why = "", str(e)
        self.password.setText(password)
        self.error.setText(why)
        for b in (self.again_btn, self.use_btn):
            b.setEnabled(bool(password))
        if why:
            self.strength.set_strength(0.0, "There is no password yet.")
            QAccessible.updateAccessibility(QAccessibleEvent(self.error, QAccessible.Event.Alert))
            return
        bits = core.password_choice_bits(**choices)
        strong = bits >= STRONG_BITS
        self.strength.set_strength(bits / FULL_BITS, f"Strong: about {bits:.0f} bits." if strong else
                                   f"Good: about {bits:.0f} bits. A longer one is harder to guess.",
                                   "strong" if strong else "good")

    def accept(self):
        password = self.password.text()
        if password:                    # there is none if it is pressed again: see done
            self.chosen.emit(password)
            super().accept()

    def done(self, result: int):
        """However it closes, it ends here."""
        super().done(result)
        self.password.setText("")


# -- Main window ---------------------------------------------------------------

COLUMN = 344      # width of the settings
SIZE, LEAST = QSize(1060, 740), QSize(860, 452)     # what the window measures at first, and at least
LIST_HEIGHT = 130, 70                               # what the list gets at least, and when there is no room for that
FRAME = QSize(16, 40)                               # what the system adds around it, at most
KEYFILE_AS_IT_IS = ("Some other program changed this key file, and its key can no longer be read. It may still open "
                    "files that were encrypted with it as it is now. For any other, use the original or a backup copy.")
NO_KEYFILE_READ = None, ("", ""), ""        # see _keyfile_id_text
LOOKING = "Looking at the folders the files will go to…"
CLIP_MARK = "application/x-cryptid-cleared"     # see _off_the_clipboard
CLIP_KEPT = "The clipboard could not be cleared: what you copied may still be there. Copy something else to replace it."
MODES = {         # verb, doing it, done, icon, invitation
    "encrypt": ("Encrypt", "Encrypting", "encrypted", "lock", "Drop files or folders to encrypt"),
    "decrypt": ("Decrypt", "Decrypting", "decrypted", "unlock", "Drop encrypted files to decrypt"),
    "verify": ("Verify", "Verifying", "verified", "verify", "Drop encrypted files to verify"),
}


def _private_text(text: str) -> QMimeData:
    """Text for the clipboard, with the marks that ask clipboard histories to leave a password out."""
    data = QMimeData()
    data.setText(text)
    if sys.platform.startswith("win"):
        for name, value in (("ExcludeClipboardContentFromMonitorProcessing", b"1"),
                            ("CanIncludeInClipboardHistory", bytes(4)), ("CanUploadToCloudClipboard", bytes(4))):
            data.setData(f'application/x-qt-windows-mime;value="{name}"', value)
    else:
        data.setData("x-kde-passwordManagerHint", b"secret")
    return data


class PasswordEdit(QLineEdit):
    """A password field. Qt would copy from it without any mark, so every way of copying goes through `taken`
    instead: the window puts the text on the clipboard, and clears it again."""
    taken = Signal(str, object)         # the text, and which clipboard (Linux has one more for what is selected)

    def __init__(self):
        super().__init__()
        self.setEchoMode(QLineEdit.EchoMode.Password)
        # Qt takes a dropped file that comes with text as a move if that is proposed, and then the program it comes
        # from may delete it. So no text field takes drops: files go to the drop zone, which only copies.
        self.setAcceptDrops(False)

    def setEchoMode(self, mode):  # noqa: N802
        super().setEchoMode(mode)
        # Showing it makes Qt drop these, and a keyboard could learn the password.
        hint = Qt.InputMethodHint
        self.setInputMethodHints(self.inputMethodHints() | hint.ImhSensitiveData | hint.ImhNoPredictiveText
                                 | hint.ImhNoAutoUppercase)

    def wipe(self):
        self.setText("")                # clear() would leave it to Ctrl+Z

    def _can_copy(self) -> bool:
        return self.echoMode() == QLineEdit.EchoMode.Normal and self.hasSelectedText()

    def copy(self):
        if self._can_copy():
            self.taken.emit(self.selectedText(), QClipboard.Mode.Clipboard)

    def cut(self):
        text = self.selectedText()
        if self._can_copy():
            self.copy()
            if QApplication.clipboard().text() == text:     # or it would be nowhere: see MainWindow._copy_secret
                self.del_()

    def keyPressEvent(self, e):  # noqa: N802
        key = QKeySequence.StandardKey
        if e.matches(key.Copy):
            self.copy()
        elif e.matches(key.Cut):
            self.cut()
        elif e.matches(key.DeleteEndOfLine) or e.matches(key.DeleteCompleteLine):    # on Linux these copy as well
            if e.matches(key.DeleteCompleteLine):
                self.home(False)
            self.deselect()
            self.end(True)
            self.copy()
            self.del_()
        else:
            super().keyPressEvent(e)

    def mouseReleaseEvent(self, e):  # noqa: N802
        if (e.button() == Qt.MouseButton.LeftButton and self._can_copy()
                and QApplication.clipboard().supportsSelection()):          # Linux: selecting is copying
            self.taken.emit(self.selectedText(), QClipboard.Mode.Selection)
        else:
            super().mouseReleaseEvent(e)

    def menu(self) -> QMenu:
        """The usual menu. The one of Qt copies by itself."""
        menu, some, can = QMenu(self), self.hasSelectedText(), self._can_copy()
        for text, do, on in (("Undo", self.undo, self.isUndoAvailable()), ("Redo", self.redo, self.isRedoAvailable()),
                             ("", None, False), ("Cut", self.cut, can), ("Copy", self.copy, can),
                             ("Paste", self.paste, bool(QApplication.clipboard().text())), ("Delete", self.del_, some),
                             ("", None, False), ("Select all", self.selectAll, bool(self.text()))):
            if do is None:
                menu.addSeparator()
                continue
            action = menu.addAction(text)
            action.setEnabled(on)
            action.triggered.connect(lambda _=False, do=do: do())
        return menu

    def contextMenuEvent(self, e):  # noqa: N802
        menu = self.menu()
        menu.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        menu.popup(e.globalPos())


def _first_info(path: str, kind: str) -> str:
    folder = os.path.dirname(path.rstrip("\\/"))
    if kind == "folder":
        return f"Folder  ·  {folder}"
    try:
        return f"{core.size_str(os.path.getsize(path))}  ·  {folder}"
    except OSError:
        return folder


class MainWindow(QWidget):
    def __init__(self):
        super().__init__()
        self.setObjectName("root")
        self.setWindowTitle(APP_NAME)
        area = self.screen().availableGeometry()
        room = area.size() - FRAME          # on a small screen, or with large text, there is not much
        self.setMinimumSize(LEAST.boundedTo(room))
        self.resize(SIZE.boundedTo(room))
        around = self.size() + FRAME        # left to the system, its lower part could end up out of the screen
        self.move(area.topLeft() + QPoint((area.width() - around.width()) // 2, (area.height() - around.height()) // 2))
        self.settings = QSettings(APP_NAME, APP_NAME)
        self.mode = "encrypt"
        self.jobs: list[Job] = []
        self.worker: Worker | None = None
        s0 = self.settings
        ui.theme.install(QApplication.instance(), self._chosen_theme())
        legacy_folder, legacy_choice = s0.value("out_folder", "", str), s0.value("out", "same", str)
        self.out_folders = {m: s0.value(f"out_folder_{m}", legacy_folder, str) for m in ("encrypt", "decrypt")}
        self.out_choice = {m: "custom" if s0.value(f"out_{m}", legacy_choice, str) == "custom" else "same"
                           for m in ("encrypt", "decrypt")}
        self.over_encrypt = "rename"     # "If a file already exists" for Encrypt; Decrypt has no memory
        # Extensions used before (comma separated: QSettings turns one-item lists into plain strings).
        self.ext_history = [e for e in s0.value("ext_history", "", str).split(",") if e]
        self._ext_flash = ""
        self.batch: list[Job] = []   # what the worker works on (or did last), in its order
        self.row_frac: list[float] = []      # how far each of them is
        self._done = 0.0             # and the sum
        self._at = -1                # the item it is on
        self._made: list[tuple] = []         # every result since the window was opened: (path of what it was made from,
        #                                      what became of that, its path, Result.source_id)
        self._out_there = True       # files can go to the folder of "Save to" (see _show_destination)
        self._clouds: dict = {}      # _key of a folder -> the service that seems to upload it, or ""
        self._cloud_agreed: set = set()      # those of them the person has agreed to decrypt into
        self._looking = False        # there are folders whose service is not known yet
        self._start_then = False     # the button was pressed: start once it is
        self._old_lines = 0          # how many lines of Details are about a list that is gone
        self._kf_known = NO_KEYFILE_READ     # the key file last read, what is said about it, and its Key ID
        self._kf_flash = "", ""      # an error about the key file at the bottom of the window, and the file it is about
        self.last_output_dir = ""
        self._closing = False        # the person asked to quit: close as soon as the worker has ended
        self._must_see = False       # the last job left something to read before the window closes
        self._not_opened = "", []    # what the window says of what it was opened with and did not add, and what that was
        self._pw_choices = PASSWORD_CHOICES  # what was chosen the last time in "Create a password"
        self._generated_pw = ""      # the password that was made there, until the fields are cleared
        self._generated_saved = False   # the user confirmed having saved it
        self._shown_for_generated = False
        self._clip: dict = {}        # token -> (what was copied, to which clipboard); cleared after a minute
        self._clip_token = 0

        self._build()
        self._load_settings()
        self.set_mode(self.settings.value("mode", "encrypt", str), initial=True)

    # -- layout --
    def _build(self):
        head = self._build_header()
        head.setContentsMargins(0, 0, 14, 0)
        body = QHBoxLayout()
        body.setSpacing(22)
        body.addLayout(self._build_queue(), 1)
        body.addWidget(self._build_settings())
        root = QVBoxLayout(self)
        root.setContentsMargins(24, 16, 10, 16)
        root.setSpacing(14)
        root.addLayout(head)
        root.addLayout(body, 1)

    def event(self, e):
        done = super().event(e)
        if e.type() in (QEvent.Type.Resize, QEvent.Type.LayoutRequest):
            # In a low window, how the job ended and Details can need part of the height of the list.
            rest = self.layout().minimumSize().height() - self.drop.minimumHeight()
            height = max(LIST_HEIGHT[1], min(LIST_HEIGHT[0], self.height() - rest))
            if height != self.drop.minimumHeight():
                self.drop.setMinimumHeight(height)
        return done

    def _build_header(self) -> QHBoxLayout:
        names = QVBoxLayout()
        names.setSpacing(0)
        mark, name = ui.Shield(36), ui.Text(APP_NAME, "title")
        for w in (mark, name):
            w.setToolTip(f"{APP_NAME} {core.APP_VERSION}")
        names.addWidget(name)
        names.addWidget(ui.Text("Encrypt before you upload or share.", "muted"))
        self.mode_sel = ui.SegmentedControl()
        self.mode_sel.changed.connect(self._mode_picked)
        self.theme_btn = ui.IconButton("theme", "Theme", 36)
        self.theme_btn.setPopupMode(QToolButton.ToolButtonPopupMode.InstantPopup)
        menu, group = QMenu(self.theme_btn), QActionGroup(self)
        self.theme_actions = {}
        for value, text in THEMES:
            act = menu.addAction(text)
            act.setCheckable(True)
            act.triggered.connect(lambda _=False, v=value: self.set_theme(v))
            group.addAction(act)
            self.theme_actions[value] = act
        self.theme_btn.setMenu(menu)
        self._show_theme()
        head = QHBoxLayout()
        head.setSpacing(12)
        head.addWidget(mark)
        head.addLayout(names)
        head.addStretch(1)
        head.addWidget(self.mode_sel)
        head.addWidget(self.theme_btn)
        return head

    def _build_queue(self) -> QVBoxLayout:
        def adders():
            files, folder = ui.Button("Add files…", icon="file"), ui.Button("Add folder…", icon="folder")
            files.clicked.connect(self.pick_files)
            folder.clicked.connect(self.pick_folder)
            return files, folder

        self.drop = ui.DropZone()
        self.drop.dropped.connect(self.add_paths)
        for b in adders():
            self.drop.add_action(b)
        self.list = ui.FileList()
        self.drop.set_content(self.list)
        self.drop.setMinimumHeight(LIST_HEIGHT[0])
        # It takes the room the others leave, instead of taking part of what the banner needs.
        self.drop.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Ignored)

        self.count_lbl = ui.Text("", "muted")
        self.add_files_btn, self.add_folder_btn = adders()
        self.clear_btn = ui.Button("Clear", "ghost")
        self.clear_btn.clicked.connect(self.clear_jobs)
        self.foot = QWidget()        # its buttons are in the drop zone while the list is empty
        foot = QHBoxLayout(self.foot)
        foot.setContentsMargins(0, 0, 0, 0)
        foot.setSpacing(8)
        foot.addWidget(self.count_lbl)
        foot.addStretch(1)
        for b in (self.clear_btn, self.add_files_btn, self.add_folder_btn):
            foot.addWidget(b)

        self.overall = ui.ThinProgress(6)
        self.overall.setAccessibleName("Overall progress")
        self.overall.setVisible(False)
        self.status = ui.ElidedText("", "muted")
        self.log_btn = ui.Button("Details", "ghost")
        self.log_btn.setCheckable(True)
        state = QHBoxLayout()
        state.setSpacing(10)
        state.addWidget(self.status, 1)
        state.addWidget(self.log_btn)
        self.banner = ui.ResultBanner()
        self.banner.action.connect(self.open_output)
        self.log = QPlainTextEdit()
        self.log.setAcceptDrops(False)          # see PasswordEdit; its viewport follows
        self.log.setObjectName("log")
        self.log.setAccessibleName("Details")
        self.log.setReadOnly(True)
        self.log.setTabChangesFocus(True)
        self.log.setMinimumHeight(40)
        self.log.setMaximumHeight(130)
        self.log.setVisible(False)
        self.log_btn.toggled.connect(self.log.setVisible)

        left = QVBoxLayout()
        left.setSpacing(10)
        left.addWidget(self.drop, 1)
        left.addWidget(self.foot)
        left.addWidget(self.overall)
        left.addWidget(self.banner)
        left.addLayout(state)
        left.addWidget(self.log)
        return left

    def _build_settings(self) -> QWidget:
        self.panel = QWidget()
        self.panel.setFixedWidth(COLUMN)
        col = QVBoxLayout(self.panel)
        col.setContentsMargins(0, 0, 0, 0)
        col.setSpacing(8)
        self._build_password(col)
        self._build_keyfile(col)

        self.level = ui.LevelSelector([(lv.value, lv.title, LEVEL_TEXTS.get(lv.value, ("",))[0]) for lv in core.LEVELS],
                                      core.DEFAULT_LEVEL, LEVEL_NOTE)
        self.level.changed.connect(self._show_level_cost)
        self._show_level_cost()
        self.level_box = QWidget()
        lb = QVBoxLayout(self.level_box)
        lb.setContentsMargins(0, 2, 0, 0)
        lb.setSpacing(8)
        lb.addWidget(ui.SectionTitle("Protection level"))
        lb.addWidget(self.level)
        col.addWidget(self.level_box)

        self._build_save(col)
        self._build_more(col)

        self.verify_note = ui.Card()
        note = QHBoxLayout()
        note.setSpacing(12)
        note.addWidget(ui.Icon("shield", 22, "accent"), 0, Qt.AlignmentFlag.AlignTop)
        note.addWidget(ui.Text(
            "Nothing is written to disk. Each file is read completely: the password, every block and the total "
            "size are checked, so you know it will decrypt before you rely on it.", "muted", wrap=True), 1)
        self.verify_note.body.addLayout(note)
        col.addWidget(self.verify_note)
        col.addStretch(1)

        # Out of the part that scrolls: that the originals go has to be in view, whatever is open or closed.
        self.remove_note = QWidget()
        rn = QHBoxLayout(self.remove_note)
        rn.setContentsMargins(2, 0, 2, 0)
        rn.setSpacing(10)
        self.remove_lbl = ui.Text("", "muted", wrap=True)
        ui.set_label_state(self.remove_lbl, "warning")
        rn.addWidget(ui.Icon("warning", 20, "warn"), 0, Qt.AlignmentFlag.AlignTop)
        rn.addWidget(self.remove_lbl, 1)
        self.start_btn = ui.TurnButton("Encrypt", "primary", "lock")
        self.start_btn.clicked.connect(self.on_start)
        self.cancel_btn = ui.TurnButton("Cancel", "danger")
        self.cancel_btn.clicked.connect(self.on_cancel)
        self.cancel_btn.setVisible(False)
        for w in (self.remove_note, self.start_btn, self.cancel_btn):
            w.setFixedWidth(COLUMN)

        self.scroll = QScrollArea()
        self.scroll.setWidgetResizable(True)
        self.scroll.setFrameShape(QFrame.Shape.NoFrame)
        self.scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.scroll.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self.scroll.setWidget(self.panel)
        side = QWidget()
        side.setFixedWidth(COLUMN + 14)          # the scroll bar lives in the margin of the window
        right = QVBoxLayout(side)
        right.setContentsMargins(0, 0, 0, 0)
        right.setSpacing(12)
        right.addWidget(self.scroll, 1)
        for w in (self.remove_note, self.start_btn, self.cancel_btn):
            right.addWidget(w)
        return side

    def _build_password(self, col: QVBoxLayout):
        self.gen_btn = ui.Button("Generate…", "ghost", "refresh")
        self.gen_btn.setAccessibleName("Generate a strong password")
        self.gen_btn.setToolTip("Makes a random password: you choose how long it is and what it has.\n"
                                "Save it in a password manager before you encrypt: it cannot be recovered.")
        self.gen_btn.clicked.connect(self.create_password)
        self.copy_pw_btn = ui.Button("Copy", "ghost", "copy")
        self.copy_pw_btn.setAccessibleName("Copy the generated password")
        self.copy_pw_btn.setToolTip(
            "Copies the generated password so you can paste it into your password manager.\n"
            "The clipboard is cleared again after one minute, and the copy is marked so that clipboard histories\n"
            "and cloud sync leave it out. Some clipboard tools ignore those marks and keep their own copy.")
        self.copy_pw_btn.setVisible(False)
        self.copy_pw_btn.clicked.connect(self.copy_generated_password)
        self.pw1, self.pw2 = PasswordEdit(), PasswordEdit()
        for edit in (self.pw1, self.pw2):
            edit.taken.connect(self._copy_secret)
        self.pw1.setAccessibleName("Password")
        self.pw2.setAccessibleName("Repeat password")
        self.pw2.setPlaceholderText("Repeat password")
        self.show_pw = ui.IconButton("eye", "Show password")
        self.show_pw.setCheckable(True)
        self.strength = ui.StrengthMeter()
        self.strength_lbl = self.strength.label
        self.weak_chk = ui.CheckBox("Use this weak password anyway")
        self.confirm_box = QWidget()
        cb = QVBoxLayout(self.confirm_box)
        cb.setContentsMargins(0, 0, 0, 0)
        cb.setSpacing(8)
        for w in (ui.FieldBox(self.pw2), self.strength, self.weak_chk):
            cb.addWidget(w)
        col.addWidget(ui.SectionTitle("Password", self.copy_pw_btn, self.gen_btn))
        col.addWidget(ui.FieldBox(self.pw1, self.show_pw))
        col.addWidget(self.confirm_box)
        self.pw1.textChanged.connect(self.update_strength)
        self.pw1.returnPressed.connect(self.on_start)
        self.pw2.returnPressed.connect(self.on_start)
        self.show_pw.toggled.connect(self._toggle_echo)

    def _build_keyfile(self, col: QVBoxLayout):
        """A second secret next to the password."""
        self.kf_path = ""
        self.kf_chk = ui.CheckBox("Also require a key file")
        self.kf_chk.setToolTip("Two factors: to open the files you will need the password AND this file.")
        self.kf_title = QWidget()
        kt = QVBoxLayout(self.kf_title)
        kt.setContentsMargins(0, 6, 0, 0)
        kt.setSpacing(2)
        kt.addWidget(ui.SectionTitle("Key file"))
        kt.addWidget(ui.Text("Only if the files were protected with one.", "small"))
        self.kf_lbl = ui.ElidedText("", "muted")
        self.kf_choose = ui.Button("Choose…")
        self.kf_choose.setAccessibleName("Choose a key file")
        self.kf_create = ui.Button("Create…")
        self.kf_create.setAccessibleName("Create a key file")
        self.kf_clear = ui.IconButton("close", "Don't use a key file")
        self.kf_row = QWidget()
        kr = QHBoxLayout(self.kf_row)
        kr.setContentsMargins(0, 0, 0, 0)
        kr.setSpacing(6)
        kr.addWidget(self.kf_lbl, 1)
        for b in (self.kf_choose, self.kf_create, self.kf_clear):
            kr.addWidget(b)
        self.kf_info = ui.ElidedText("", "small")
        for w in (self.kf_title, self.kf_chk, self.kf_row, self.kf_info):
            col.addWidget(w)
        self.kf_chk.toggled.connect(lambda _on: self._refresh_keyfile_ui())
        self.kf_choose.clicked.connect(self.pick_keyfile)
        self.kf_create.clicked.connect(self.create_keyfile)
        self.kf_clear.clicked.connect(lambda: self.set_keyfile(""))

    def _build_save(self, col: QVBoxLayout):
        self.cmb_out = ui.ComboBox([("Next to each original", "same"), ("A folder I choose", "custom")], "same")
        self.cmb_out.setAccessibleName("Save to")
        self.out_lbl = ui.ElidedText("", "muted")
        browse = ui.Button("Browse…")
        browse.setAccessibleName("Browse for the folder to save to")
        browse.clicked.connect(self.pick_out_folder)
        self.out_row = QWidget()
        orow = QHBoxLayout(self.out_row)
        orow.setContentsMargins(0, 0, 0, 0)
        orow.addWidget(self.out_lbl, 1)
        orow.addWidget(browse)
        self.out_note = ui.Text("", "small", wrap=True)
        ui.set_label_state(self.out_note, "error")
        self.cloud_note = ui.Text("", "small", wrap=True)
        ui.set_label_state(self.cloud_note, "warning")
        self.chk_salvage = ui.CheckBox("Recover what is readable from damaged files")
        self.chk_salvage.setToolTip(
            "Normally a damaged file restores nothing. With this, everything that could still be read and "
            "checked before the damage is kept,\nclearly marked: folders get “(incomplete)” added and a file "
            "that was cut short ends in “.partial”. The password must still be right.")
        self.save_box = QWidget()
        sb = QVBoxLayout(self.save_box)
        sb.setContentsMargins(0, 6, 0, 4)
        sb.setSpacing(8)
        for w in (ui.SectionTitle("Save to"), self.cmb_out, self.out_row, self.out_note, self.cloud_note,
                  self.chk_salvage):
            sb.addWidget(w)
        self.cmb_out.currentIndexChanged.connect(self._out_changed)
        col.addWidget(self.save_box)

    def _build_more(self, col: QVBoxLayout):
        """What most people never touch."""
        self.more = ui.CollapsibleSection("More options")

        def option(lay, text, control, *after):
            control.setAccessibleName(text)
            for w in (ui.Text(text, "small"), control, *after):
                lay.addWidget(w)

        self.cmb_comp = ui.ComboBox([("Automatic (recommended)", "auto"), ("Fast", "fast"),
                                     ("Smallest (slow)", "lzma"), ("None", "none")], "auto")
        self.ext_edit = QLineEdit()
        self.ext_edit.setAcceptDrops(False)     # see PasswordEdit
        self.ext_edit.setPlaceholderText(core.DEFAULT_EXTENSION)
        self.ext_edit.setMaxLength(24)
        self.ext_edit.setToolTip("Added to the name of every encrypted file or folder. Leave empty to use .enc")
        self.ext_preview = ui.Text("", "small", wrap=True)
        self.chk_hide = ui.CheckBox("Hide the file names")
        self.chk_hide.setToolTip(
            "The encrypted file gets a random name instead of “name.enc”, so the cloud does not see what it is.\n"
            "The real name is stored inside and comes back when you decrypt. Verify shows what a file contains.")
        self.chk_verify = ui.CheckBox("Check the encrypted file before finishing")
        self.chk_verify.setChecked(True)
        after = [("Keep the originals (safest)", "keep")]
        if core.TRASH_AVAILABLE:
            after.append((f"Move the originals to the {TRASH_NAME}", "trash"))
        after += [("Delete the originals permanently", "delete"), ("Overwrite, then delete (best effort)", "wipe")]
        self.cmb_after = ui.ComboBox(after, "keep")
        self.cmb_after.setToolTip(
            "Originals are only touched after the encrypted file was read back, decrypted in full and\n"
            "matched the original byte for byte. Overwriting is not a guaranteed erase on SSDs.")
        self.enc_opts = QWidget()
        eo = QVBoxLayout(self.enc_opts)
        eo.setContentsMargins(0, 0, 0, 0)
        eo.setSpacing(7)
        option(eo, "Compression", self.cmb_comp)
        option(eo, "File extension", self.ext_edit, self.ext_preview)
        eo.addWidget(self.chk_hide)
        eo.addWidget(self.chk_verify)
        option(eo, "After encrypting", self.cmb_after)
        self.more.body.addWidget(self.enc_opts)

        over, said = [("Keep both (add a number)", "rename"), ("Skip it", "skip")], (
            f"Replacing it is not offered, because Cryptid cannot use the {TRASH_NAME} on this computer: the old file\n"
            "would be gone for good.")
        if core.TRASH_AVAILABLE:
            over.insert(1, (f"Replace it (old one to the {TRASH_NAME})", "overwrite"))
            said = (
                f"“Replace it” moves the file that is already there to the {TRASH_NAME}, and the new one takes its\n"
                "name. Where that is not possible, both are kept. Of what was made since this window was opened, it\n"
                "only replaces the result of the same original: if that one was removed, or another file was saved with\n"
                "its name, both are kept. Never replaced: a folder, a key file, a file this job still has to read and,\n"
                "when decrypting or if the originals are removed after encrypting, an encrypted file. The new item\n"
                "then gets a free name, and the list says why. Encrypt remembers this choice; Decrypt always starts\n"
                "at “Keep both”.")
        self.cmb_over = ui.ComboBox(over, "rename")
        self.cmb_over.setToolTip(said)
        option(self.more.body, "If a file already exists", self.cmb_over)
        col.addWidget(self.more)

        self.ext_edit.textChanged.connect(self._refresh_ext_ui)
        self.chk_hide.toggled.connect(self._refresh_ext_ui)
        self.cmb_after.currentIndexChanged.connect(self._after_changed)
        for changed in (self.cmb_comp.currentIndexChanged, self.cmb_over.currentIndexChanged, self.chk_verify.toggled):
            changed.connect(self._refresh_more)
        self.more.toggled.connect(self._more_toggled)

    def _more_toggled(self, on: bool):
        if on:              # it opens below what is in view: bring it up once it has its full height
            QTimer.singleShot(ui.ANIMATION_MS + 60, self, self._show_more)

    def _show_more(self):
        bar = self.scroll.verticalScrollBar()
        bar.setValue(max(bar.value(), self.more.y() - 6))

    def _refresh_more(self):
        """The line of the closed section: only what is not as it comes."""
        enc, said = self.mode == "encrypt", []
        after = self.cmb_after.currentData() if enc else "keep"
        if after != "keep":
            said.append({"trash": f"Originals to the {TRASH_NAME}", "delete": "Originals deleted",
                         "wipe": "Originals overwritten and deleted"}[after])
        if enc:
            ext, err = self._ext_state()
            if self.cmb_comp.currentData() != "auto":
                said.append({"fast": "Fast compression", "lzma": "Smallest size",
                             "none": "No compression"}[self.cmb_comp.currentData()])
            if err or ext != core.DEFAULT_EXTENSION:
                said.append("Extension not valid" if err else f".{ext}")
            if self.chk_hide.isChecked():
                said.append("Names hidden")
            if not self.chk_verify.isChecked():
                said.append("Not checked")
        if self.cmb_over.currentData() != "rename":
            said.append({"overwrite": "Replaces files", "skip": "Skips existing files"}[self.cmb_over.currentData()])
        self.more.set_summary("  ·  ".join(said) or "As recommended")
        self.remove_lbl.setText({
            "trash": f"The originals will be moved to the {TRASH_NAME} after encrypting.",
            "delete": "The originals will be deleted permanently after encrypting.",
            "wipe": "The originals will be overwritten and deleted after encrypting."}.get(after, ""))
        self.remove_note.setVisible(after != "keep")

    def _show_level_cost(self, *_):
        level = next(lv for lv in core.LEVELS if lv.value == self.level.value())
        cost = LEVEL_TEXTS.get(level.value, ("", ""))[1]
        self.level.set_detail(f"{level.memory_mb} MB of memory" + (f", {cost}" if cost else ""))

    # -- settings --
    def _load_settings(self):
        s = self.settings
        for cb, key in ((self.cmb_comp, "comp"), (self.cmb_over, "over")):
            idx = cb.findData(s.value(key, cb.currentData(), str))
            if idx >= 0:
                cb.setCurrentIndex(idx)
        # "kdf", its name in older versions, is not read: they stored "strong" without anybody choosing it.
        self.level.set_value(s.value("level", core.DEFAULT_LEVEL, str))
        self.chk_verify.setChecked(s.value("verify", True, bool))
        self.chk_hide.setChecked(s.value("hide_names", False, bool))
        self.log_btn.setChecked(s.value("log", False, bool))
        self.ext_edit.setText(s.value("ext", "", str))
        self.kf_path = s.value("keyfile", "", str)
        self.kf_chk.setChecked(s.value("keyfile_on", False, bool))

    def _save_settings(self):
        s = self.settings
        s.setValue("mode", self.mode)
        s.setValue("comp", self.cmb_comp.currentData())
        s.setValue("level", self.level.value())
        self._stash_overwrite()
        s.setValue("over", self.over_encrypt)         # the choice made in Decrypt is never stored
        s.setValue("verify", self.chk_verify.isChecked())
        s.setValue("hide_names", self.chk_hide.isChecked())
        s.setValue("log", self.log_btn.isChecked())
        s.setValue("keyfile", self.kf_path)           # only the location, never the contents
        s.setValue("keyfile_on", self.kf_chk.isChecked())
        s.setValue("ext_history", ",".join(self.ext_history))
        ext, err = self._ext_state()
        if not err:
            s.setValue("ext", "" if ext == core.DEFAULT_EXTENSION else ext)
        self._stash_destination()
        for m in ("encrypt", "decrypt"):
            s.setValue(f"out_{m}", self.out_choice[m])
            s.setValue(f"out_folder_{m}", self.out_folders[m])
        for old in ("out", "out_folder", "kdf"):
            s.remove(old)

    # -- mode / theme --
    def _chosen_theme(self) -> str:
        """Dark, unless the person chose another one. "theme" is from older versions, which stored "system" every time
        they closed without anybody choosing it. The other two could only come from the menu."""
        chosen, older = (self.settings.value(key, "", str) for key in ("theme_chosen", "theme"))
        return chosen if chosen in dict(THEMES) else older if older in ("light", "dark") else "dark"

    def set_theme(self, scheme: str):
        """From the menu, and the only place where it is stored."""
        ui.theme.set_scheme(scheme)
        self.settings.setValue("theme_chosen", ui.theme.scheme)
        self.settings.remove("theme")
        self._show_theme()

    def _show_theme(self):
        self.theme_actions[ui.theme.scheme].setChecked(True)
        self.theme_btn.set_label(f"Theme: {dict(THEMES)[ui.theme.scheme].lower()}")

    def _stash_overwrite(self):
        """Remember "If a file already exists" while the control still shows the choice for Encrypt."""
        if self.mode == "encrypt":
            self.over_encrypt = self.cmb_over.currentData()

    def _stash_destination(self):
        """Remember what the 'Save to' controls say for the mode being left."""
        if self.mode in self.out_choice:
            self.out_choice[self.mode] = self.cmb_out.currentData()

    def _apply_destination(self, mode: str):
        """Show the 'Save to' choice of this mode."""
        if mode not in self.out_choice:
            return
        self.cmb_out.blockSignals(True)
        self.cmb_out.setCurrentIndex(self.cmb_out.findData(self.out_choice[mode]))
        self.cmb_out.blockSignals(False)
        self._show_destination()

    def _show_destination(self) -> bool:
        """The folder of 'Save to', and whether files can go there now. If it is missing (a drive that is not
        connected) the choice stays and this says so: where decrypted files go never changes on its own."""
        custom, folder = self.cmb_out.currentData() == "custom", self.out_folders.get(self.mode, "")
        there = not custom or bool(folder) and os.path.isdir(folder)
        self.out_row.setVisible(custom)
        self.out_lbl.setText(folder or "No folder chosen")
        self.out_lbl.setToolTip(ui.plain_tooltip(folder))
        self.out_note.setText("" if there else "This folder is not available. Connect its drive, or choose another one."
                              if folder else "Choose the folder to save to.")
        self.out_note.setVisible(not there)
        self._out_there = there
        self._drop_start()
        self._show_cloud()
        return there

    # -- folders that seem to be uploaded --
    def _saves_to(self, jobs: list) -> dict:
        """The different folders where Decrypt would restore these files: _key -> path. Nothing in the other modes:
        what Encrypt writes may be uploaded."""
        if self.mode != "decrypt":
            return {}
        if self.cmb_out.currentData() == "custom":
            folder = self.out_folders["decrypt"]
            return {_key(folder): folder} if self._out_there else {}
        return {_key(folder): folder for folder in dict.fromkeys(os.path.dirname(j.path) for j in jobs)}

    def _look_at(self, folders: dict, seconds: float) -> bool:
        """Finds out which of these folders seem to be uploaded, each one only once: the engine looks at the disk, and
        there can be thousands. False if there was no time for all of them."""
        end = time.monotonic() + seconds
        for key, folder in folders.items():
            if key not in self._clouds:
                if time.monotonic() > end:
                    return False
                self._clouds[key] = core.cloud_service(folder)
        return True

    def _show_cloud(self):
        """The note under "Save to". With many folders it looks at a few each time, so that the window still answers."""
        folders = self._saves_to(self.jobs)
        known = self._look_at(folders, 0.03)
        found = [self._clouds.get(key, "") for key in folders]
        services = sorted(set(found) - {""})
        if services:
            what = ("this folder" if self.cmb_out.currentData() == "custom" else
                    "the folder of some of these files" if not all(found) else
                    "the folder of these files" if len(found) == 1 else "the folders of these files")
            self.cloud_note.setText(
                f"{' and '.join(services)} seem{'s' if len(services) == 1 else ''} to keep {what} in the cloud. What "
                "is restored there is not encrypted, and will be uploaded.")
        self.cloud_note.setVisible(bool(services))
        if not known:
            if not self._looking:
                self._looking = True
                QTimer.singleShot(0, self, self._look_on)
        elif self._start_then:
            self.on_start()

    def _look_on(self):
        self._looking = False
        self._show_cloud()

    def _drop_start(self):
        """Forgets a start that was waiting for that look: the person is doing something else."""
        if self._start_then:
            self._start_then = False
            if self.status._full == LOOKING:
                self.flash("")

    def _agree_to_upload(self, jobs: list) -> bool:
        """Asks before decrypting into a folder that seems to be uploaded, until the person agrees to it once."""
        folders = self._saves_to(jobs)
        if not self._look_at(folders, 0.3):
            self.flash(LOOKING)
            self._start_then = True         # _show_cloud goes on, and then starts
            self._show_cloud()
            return False
        new = [key for key in folders if self._clouds[key] and key not in self._cloud_agreed]
        if not new:
            return True
        who, more = " and ".join(sorted({self._clouds[key] for key in new})), len(new) - 1
        where = quoted(_short(folders[new[0]], 120)) + (f" and {_count(more, 'more folder')}" if more else "")
        if not ui.ConfirmDialog(
                "Decrypt into the cloud?",
                ui.breakable(f"{where} seem{'' if more else 's'} to be kept in the cloud by {who}."),
                f"The restored files are not encrypted. {who} would upload them as they are, and whoever gets into "
                "that account could read them. To avoid it, go back and choose another folder in “Save to”.",
                go="Decrypt anyway", back="Go back", parent=self).ask():
            return False
        self._cloud_agreed.update(new)
        return True

    def _mode_picked(self, mode: str):
        if mode != self.mode:        # set_mode moves the selector too: that must not start it all over again
            self.set_mode(mode)

    def set_mode(self, mode: str, initial: bool = False):
        if mode not in MODES:
            mode = "encrypt"
        if self.worker is not None:
            return
        changed, cleared = mode != self.mode, False
        same_kind = {self.mode, mode} <= {"decrypt", "verify"}   # both work on .enc files
        if changed:
            self.banner.hide()       # it was about the other mode
        if changed and self.jobs:
            if same_kind:
                for j in self.jobs:
                    j.forget()
                    j.row.reset()
            else:
                self.clear_jobs()
                cleared = True
        if not initial:
            self._stash_destination()
        self._stash_overwrite()
        self.mode = mode
        ui.theme.set_mode(mode)
        self.mode_sel.set_value(mode)
        enc, ver = mode == "encrypt", mode == "verify"
        for w in (self.confirm_box, self.gen_btn, self.level_box, self.enc_opts):
            w.setVisible(enc)
        self.save_box.setVisible(not ver)
        self.more.setVisible(not ver)
        self.chk_salvage.setVisible(mode == "decrypt")
        if changed:
            self.chk_salvage.setChecked(False)     # a rescue tool: on only when asked for, each time
            self.cmb_over.setCurrentIndex(self.cmb_over.findData(
                self.over_encrypt if enc else "rename"))   # replacing plain files: also only when asked for
        self.verify_note.setVisible(ver)
        self._apply_destination(mode)
        self.pw1.setPlaceholderText("Password" if enc else "Password used to encrypt")
        self._show_invitation()
        self.start_btn.set_icon(MODES[mode][3])
        self._forget_password()
        self.update_strength()
        self._refresh_more()
        self.refresh_queue()      # also refreshes the key file area
        if not initial:
            self.flash("List cleared because you switched mode." if cleared else "", "muted")

    def _show_invitation(self):
        ext, _err = self._ext_state()
        hint = {
            "encrypt": f"Each file or folder becomes one .{ext or core.DEFAULT_EXTENSION} file you can upload or share.",
            "decrypt": "You can also drop a folder: every encrypted file inside it is added.",
            "verify": "Checks that a file is complete and the password is right, without writing anything to disk.",
        }[self.mode]
        self.drop.set_message(*MODES[self.mode][3:], hint)

    # -- file extension --
    def _ext_state(self):
        """(extension, error): the cleaned extension typed in the field, or an error message."""
        try:
            return core.clean_extension(self.ext_edit.text()), ""
        except ValueError as e:
            return None, str(e)

    def _known_exts(self) -> list:
        """Extensions this app has produced (or is about to): used to recognise and strip them."""
        out = [core.DEFAULT_EXTENSION]
        ext, err = self._ext_state()
        for e in self.ext_history + ([ext] if not err else []):
            if e not in out:
                out.append(e)
        return out

    def _remember_ext(self, ext: str):
        self.ext_history = [e for e in self.ext_history if e != ext]
        if ext != core.DEFAULT_EXTENSION:
            self.ext_history.insert(0, ext)
        del self.ext_history[12:]
        self.settings.setValue("ext_history", ",".join(self.ext_history))
        self.settings.setValue("ext", "" if ext == core.DEFAULT_EXTENSION else ext)
        self.settings.sync()

    def _refresh_ext_ui(self):
        ext, err = self._ext_state()
        if self._ext_flash and self.status._full == self._ext_flash:
            self.flash("", "muted")   # the error shown at the bottom was about the old text
            self._ext_flash = ""
        ui.set_label_state(self.ext_preview, "error" if err else "")
        if err:
            self.ext_preview.setText(err)
        elif self.chk_hide.isChecked():
            self.ext_preview.setText(f"Result: a random name such as 3f9c1a7be2d04c55.{ext}")
        else:
            sample = _name(self.jobs[0].path) if self.jobs and self.mode == "encrypt" else "example.pdf"
            self.ext_preview.setText(f"Result: {_short(sample, 28)}.{ext}")
        self._refresh_more()
        self._show_invitation()

    # -- queue --
    def pick_files(self):
        self._drop_start()
        with ui.no_drops_in_choosers():
            if self.mode in ("decrypt", "verify"):
                masks = " ".join(f"*.{e}" for e in self._known_exts())
                paths, _ = QFileDialog.getOpenFileNames(self, "Choose encrypted files", "",
                                                        f"Encrypted files ({masks});;All files (*)")
            else:
                paths, _ = QFileDialog.getOpenFileNames(self, "Choose files to encrypt")
        if paths:
            self.add_paths(paths)

    def pick_folder(self):
        self._drop_start()
        with ui.no_drops_in_choosers():
            path = QFileDialog.getExistingDirectory(self, "Choose a folder")
        if path:
            self.add_paths([path])

    def add_paths(self, paths: list, others=(), keep_mode: bool = False) -> list:
        """`others`: what came with them and is not a file on this computer. `keep_mode`: the mode was asked for, so it
        stays also if they are encrypted already. Returns what was not added: (path, why) of each."""
        if self.worker is not None:
            return []
        paths = [os.path.normpath(p if os.path.isabs(p) else os.path.join(os.getcwd(), p)) for p in paths if p]
        if (self.mode == "encrypt" and not keep_mode and not self.jobs and paths
                and all(core.is_encv_file(p) for p in paths)):
            self.set_mode("decrypt")
            self.flash("Those files are already encrypted, so I switched to Decrypt.", "muted")
        known = {_key(j.path): j for j in self.jobs}        # the last row of each
        added = waiting = 0
        left_out = []
        seen = set()            # a folder and one below it can come together: each thing counts once

        def again(path: str) -> bool:
            before = len(seen)
            seen.add(_key(path))
            return len(seen) == before

        def take(path: str, kind: str):
            nonlocal added, waiting
            if again(path):
                return
            job = known.get(_key(path))
            if job is not None and not job.finished():
                waiting += 1
                self.append_log(f"Already in the list: {quoted(path)}")
                return
            if job is None or job.original in _FATES:       # what is known about the first result has to stay in view
                if job is not None:
                    job.set_apart()
                self._add_job(path, kind)
            else:                               # adding it again is asking for it again
                job.forget()
                job.needs_key = None
                job.row.reset()
            added += 1

        def leave_out(path: str, why: str):
            if not again(path):
                left_out.append((path, why))
                self.append_log(f"Not added ({why}): {quoted(path)}")

        for other in others:
            leave_out(_short(other, 200), "not a file on this computer")
        for p in paths:
            if core.is_encv_file(p):
                if self.mode == "encrypt":
                    leave_out(p, _ENCRYPTED)
                else:
                    take(p, "enc")
            elif self.mode == "encrypt" and (os.path.isdir(p) or os.path.isfile(p)):
                take(p, "folder" if os.path.isdir(p) else "file")
            elif os.path.isdir(p):
                links, unreadable = [], []
                found = core.encrypted_files_in(p, links, unreadable)
                for f in found:
                    take(f, "enc")
                for link in links:
                    leave_out(link, "link")
                for bad in unreadable:
                    leave_out(bad, "could not be read")
                if not (found or links or unreadable):
                    leave_out(p, _NONE_INSIDE)
            else:
                leave_out(p, _why_not(p))
        if added:
            self.banner.hide()       # how the last job ended says nothing about the new items
        self.refresh_queue()
        said = [f"{_count(len(left_out))} not added"] if left_out else []
        if waiting:
            said.append(f"{_count(waiting)} already in the list")
        if said:
            self.flash(", ".join(said) + " (see Details).", "muted")
        return left_out

    # -- opened with something --
    def can_take(self, mode: str) -> bool:
        """Whether another launch can leave its files here, without taking anything from the person: neither the list,
        nor what was typed or chosen, nor a start that is waiting."""
        if (self.worker is not None or self._closing or self._start_then or not self.isVisible()
                or QApplication.activeModalWidget() is not None):
            return False
        # Nobody has looked at these files yet: their originals must not end up among the ones that will be removed. That
        # choice is still there when the mode changes.
        if "encrypt" in (mode, self.mode) and self.cmb_after.currentData() != "keep":
            return False
        if self._must_see and self.banner.isVisible():      # adding something would hide it
            return False
        # A change of mode forgets the password, the list, how the last job ended, and these two choices of Decrypt.
        return mode == self.mode or not (
            self.jobs or self.pw1.text() or self.pw2.text() or self.banner.isVisible()
            or self.chk_salvage.isChecked() or self.mode != "encrypt" and self.cmb_over.currentData() != "rename")

    def take(self, mode: str, paths: list):
        """What another launch left here. See cryptid_handover."""
        self.open_with(mode, paths)
        if not self.isActiveWindow():
            self.setWindowState(self.windowState() & ~Qt.WindowState.WindowMinimized)
            self.raise_()
            self.activateWindow()

    def open_with(self, mode: str, paths: list, wrong=()):
        """The files the window was opened for, in the mode that was asked for. It is the same as dropping them on it:
        the person sets the rest and starts. `wrong`: (what, why) of what was not even a file."""
        text, before = self._not_opened
        if text != self.status._full:           # it says something else by now
            before = []
        if mode and mode != self.mode:
            self.set_mode(mode)
        for what, why in wrong:
            self.append_log(f"Not added ({why}): {quoted(what)}")
        # File Explorer opens the files of one selection one by one: what it says is about all of them, each one once.
        known = set(before)
        out = [*before, *wrong, *(each for each in self.add_paths(paths, keep_mode=True) if each not in known)]
        if out:
            self.flash(self._why_not_opened(out), "warn")
            self._not_opened = self.status._full, out

    def _why_not_opened(self, out: list) -> str:
        (what, why), same = out[0], len({why for _what, why in out}) == 1
        if len(out) == 1:
            said, them = f"{quoted(_short(_name(what), 60))} was not added: {why}.", "it"
        else:
            said, them = f"{_count(len(out))} were not added{f': {why}' if same else ''} (see Details).", "them"
        other = {_ENCRYPTED: "decrypt", _NOT_OURS: "encrypt", _NONE_INSIDE: "encrypt"}.get(why) if same else None
        if other and not self.jobs:             # with something in the list, the change of mode would clear it
            said += f" To {other} {them}, switch to {MODES[other][0]} and add {them} again."
        return said

    def _add_job(self, path: str, kind: str):
        row = ui.FileRow(_name(path), _first_info(path, kind), kind, path)
        job = Job(path, self.list.add(row), row)
        row.removed.connect(lambda _r, j=job: self.remove_job(j))
        self.jobs.append(job)

    def remove_job(self, job: Job):
        if self.worker is not None:
            return
        self.list.takeItem(self.list.row(job.item))
        job.row.deleteLater()
        self.jobs.remove(job)
        if not self.jobs:
            self._list_gone()
        self.refresh_queue()

    def clear_jobs(self):
        if self.worker is not None:
            return
        self.list.clear()
        self.jobs.clear()
        self._list_gone()
        self.banner.hide()
        self.refresh_queue()

    def _list_gone(self):
        """What Details says now is about a list that is gone: see _drop_old_details."""
        self._old_lines = 0 if self.log.document().isEmpty() else self.log.blockCount()

    def refresh_queue(self):
        n, left = len(self.jobs), sum(not j.finished() for j in self.jobs)
        self.drop.set_empty(not n)
        self.foot.setVisible(n > 0)
        self.count_lbl.setText(_count(n) + (f", {n - left} finished" if 0 < left < n else ""))
        self.clear_btn.setEnabled(self.worker is None)
        verb = MODES[self.mode][0]
        self.start_btn.setText(f"{verb} {_count(left)}" if left else verb)
        self.start_btn.setEnabled(left > 0 and self.worker is None)
        self._drop_start()                  # the list is not the one the button was pressed for
        self._show_cloud()
        self._refresh_ext_ui()
        self._refresh_keyfile_ui()

    # -- key file --
    def _jobs_needing_keyfile(self, jobs: list) -> int:
        if self.mode == "encrypt":
            return 0
        for j in jobs:
            if j.needs_key is None:
                j.needs_key = core.file_needs_keyfile(j.path)
        return sum(j.needs_key for j in jobs)

    def set_keyfile(self, path: str):
        self._drop_start()
        self.kf_path = path
        self._refresh_keyfile_ui()

    def pick_keyfile(self):
        self._drop_start()
        start = os.path.dirname(self.kf_path) if self.kf_path else os.path.expanduser("~")
        with ui.no_drops_in_choosers():
            path, _ = QFileDialog.getOpenFileName(
                self, "Choose the key file", start,
                f"Key files (*.{core.KEYFILE_EXTENSION});;All files (*)")
        if path:
            self.set_keyfile(os.path.normpath(path))
            if self.mode == "encrypt":
                self.kf_chk.setChecked(True)

    def create_keyfile(self):
        self._drop_start()
        dlg = KeyfileDialog(self, os.path.dirname(self.kf_path) if self.kf_path else "")
        if dlg.exec() == QDialog.DialogCode.Accepted and dlg.path:
            self.set_keyfile(dlg.path)
            self.kf_chk.setChecked(True)

    def _keyfile_id_text(self):
        """(text, state) describing the chosen key file. State: "", "error", or "altered" if some other program changed
        it so much that only what was encrypted with it as it is now can be opened. It is read again only if it is
        another one, it changed, or it could not be read."""
        if not self.kf_path:
            return "", ""
        try:
            st = os.stat(self.kf_path)
            now = self.kf_path, st.st_mtime_ns, st.st_size
        except (OSError, ValueError):
            now = None
        known, (_text, state), _key_id = self._kf_known
        if now is None or now != known or state == "error":
            key_id = ""
            try:
                key_id = core.keyfile_id(core.load_keyfile(self.kf_path))
                said = f"Key ID: {key_id}  (the same ID must show when you decrypt)", ""
            except core.FormatError as e:
                said = str(e), "altered" if str(e) == core.KEYFILE_ALTERED else "error"
            self._kf_known = now, said, key_id
        return self._kf_known[1]

    def _refresh_keyfile_ui(self):
        enc = self.mode == "encrypt"
        self.kf_chk.setVisible(enc)
        self.kf_create.setVisible(enc)
        self.kf_clear.setVisible(not enc and bool(self.kf_path))
        self.kf_title.setVisible(not enc)
        shown = self.kf_chk.isChecked() or not enc
        self.kf_row.setVisible(shown)
        self.kf_lbl.setText(self.kf_path or "No key file chosen")
        self.kf_lbl.setToolTip(ui.plain_tooltip(clean_text(self.kf_path)))
        text, state = self._keyfile_id_text() if shown else ("", "")
        lines, need = [text], len(self.jobs) if enc else self._jobs_needing_keyfile(self.jobs)
        if enc and shown and not state:
            lines.append("Keep it apart from your encrypted files, and make a backup: without it AND the password "
                         "nothing can be opened.")
        elif not enc and need and not self.kf_path:
            lines, state = [self._needs_keyfile(need)], "error"
        elif not enc and self.jobs and self.kf_path and not need:
            lines, state = ["None of these files needs a key file; it will be ignored."], ""
        elif not enc and state == "altered":
            lines = [KEYFILE_AS_IT_IS]
        ui.set_label_state(self.kf_info, "warning" if state == "altered" and not enc else
                           "error" if need and state else "")
        self.kf_info.set_lines(*lines)
        self.kf_info.setVisible(any(lines))
        said, about = self._kf_flash
        wrong = shown and bool(state or not self.kf_path) if enc else need and state == "error"
        if said and (not wrong or about != self.kf_path):       # that is solved, or about another file
            self._kf_flash = "", ""
            if self.status._full == said:
                self.flash("")

    def _keyfile_error(self, text: str):
        """At the bottom of the window, until it is solved. The file is read again: what is shown of it can be old."""
        self._kf_known = NO_KEYFILE_READ
        self._refresh_keyfile_ui()
        self.flash(text, "err")
        self._kf_flash = self.status._full, self.kf_path

    @staticmethod
    def _needs_keyfile(need: int) -> str:
        return f"{need} of these files {'needs' if need == 1 else 'need'} a key file. Choose it first."

    def _keyfile_for_run(self, jobs: list):
        """(path or None, error). Validates before anything starts."""
        if self.mode == "encrypt":
            if not self.kf_chk.isChecked():
                return None, ""
            if not self.kf_path:
                return None, "Choose or create a key file, or untick “Also require a key file”."
        else:
            need = self._jobs_needing_keyfile(jobs)
            if not need:
                return None, ""
            if not self.kf_path:
                return None, self._needs_keyfile(need)
        key_id, shown = "", self._kf_known[2]
        try:
            key_id = core.keyfile_id(core.load_keyfile(self.kf_path))
        except core.FormatError as e:
            # The engine still opens what was encrypted with it as it is now. To encrypt it must not be used.
            if self.mode == "encrypt" or str(e) != core.KEYFILE_ALTERED:
                return None, str(e)
        if shown and key_id != shown:       # the person was told that this ID would show when decrypting
            now = f"it is {key_id}" if key_id else "its key cannot be read"
            return None, (f"The key file has changed: its Key ID was {shown}, and now {now}. Check that it is the right "
                          "one, and start again.")
        return self.kf_path, ""

    # -- settings widgets --
    def _toggle_echo(self, on: bool):
        mode = QLineEdit.EchoMode.Normal if on else QLineEdit.EchoMode.Password
        self.pw1.setEchoMode(mode)
        self.pw2.setEchoMode(mode)
        self.show_pw.set_icon("eye_off" if on else "eye", "Hide password" if on else "Show password")

    def update_strength(self):
        self._drop_start()                  # the password is not the one the button was pressed with
        pw = self.pw1.text()
        enc = self.mode == "encrypt"
        self.copy_pw_btn.setVisible(enc and bool(pw) and pw == self._generated_pw)
        if not enc:
            return
        value, state, text = 0.0, "", "Use six or more random words, or generate a password."
        if pw:
            ent, ok, hint = core.password_feedback(pw)
            value = max(min(ent / FULL_BITS, 1.0), 0.04)
            if not ok:
                state, text = "weak", f"{hint.rstrip('.')} (about {ent:.0f} bits)."
            elif ent < STRONG_BITS:
                # A sentence of four or five long words gets here too, and the engine cannot tell it from chance.
                state, text = "good", "Good, if chosen at random. A sentence is easier to guess."
            else:
                state, text = "strong", "Strong."
        self.strength.set_strength(value, text, state)
        self.weak_chk.setVisible(state == "weak")
        if state != "weak":
            self.weak_chk.setChecked(False)

    def create_password(self):
        self._drop_start()
        dlg = PasswordDialog(self._pw_choices, self)
        dlg.chosen.connect(self.use_new_password)
        dlg.exec()
        self._pw_choices = dlg.choices()
        dlg.deleteLater()

    def use_new_password(self, pw: str):
        """Puts in both fields a password that was just made, and exists nowhere else."""
        self._generated_pw = pw
        self._generated_saved = False
        if not self.show_pw.isChecked():       # it has to be read to be saved
            self.show_pw.setChecked(True)
            self._shown_for_generated = True
        self.pw1.setText(pw)
        self.pw2.setText(pw)
        self.update_strength()
        self.flash("Password generated: save it somewhere safe before you encrypt.", "muted")

    def copy_generated_password(self):
        if self._generated_pw:
            self._copy_secret(self._generated_pw)

    def _copy_secret(self, text: str, where=QClipboard.Mode.Clipboard):
        """Everything that is copied from a password field goes this way."""
        self._clip_token += 1
        token, board = self._clip_token, QApplication.clipboard()
        board.setMimeData(_private_text(text), where)
        copied = board.text(where) == text      # not while another program holds the clipboard
        if copied:                              # then what was copied before is no longer there. If not, it may be
            self._clip = {t: v for t, v in self._clip.items() if v[1] != where}
        self._clip[token] = text, where         # also if it cannot be seen there: it may have got there all the same
        QTimer.singleShot(60_000, self, lambda: self._clear_clipboard(token))
        if where != QClipboard.Mode.Clipboard:
            return
        if copied:
            self.flash("Copied. The clipboard is cleared again in one minute.", "muted")
        else:
            self.flash("It was not copied: another program is using the clipboard. Try again.", "err")

    def _clear_clipboard(self, token=None, tries: int = 5):
        """Take what was copied off the clipboard again, unless something else was copied since.
        A timer only acts for the copy that started it: copying again restarts the minute."""
        for again in self._uncopy(token, insist=tries < 3):
            if tries:
                QTimer.singleShot(1000, self, lambda t=again: self._clear_clipboard(t, tries - 1))
            else:
                self._clip.pop(again, None)
                self.flash(CLIP_KEPT, "err")

    def _uncopy(self, token=None, insist: bool = False) -> list:
        """Forgets what was copied once it is certain that it is not there. Returns the tokens to look at again."""
        again = []
        for its_token, (text, where) in list(self._clip.items()):
            if token is None or token == its_token:
                if self._off_the_clipboard(text, where, insist):
                    del self._clip[its_token]
                else:
                    again.append(its_token)
        return again

    @staticmethod
    def _off_the_clipboard(text: str, where, insist: bool) -> bool:
        """Takes `text` off it. True only if it is certain that it is not there.
        While another program holds the clipboard it cannot be changed, and it reads as if it were empty. What tells is
        a mark: if one can be put there and read again, it has taken the place of anything else. So when it reads
        empty this waits, because it could be what the person copied later, and only puts the mark if told to insist."""
        board = QApplication.clipboard()
        now, data = board.text(where), board.mimeData(where)
        if now == text:
            board.clear(where)
            if board.text(where) == text:
                return False
        elif now or data is not None and data.formats() and not data.hasText():     # something else was copied since
            return True
        elif not insist:
            return False
        mark = QMimeData()
        mark.setData(CLIP_MARK, b"1")
        board.setMimeData(mark, where)
        data = board.mimeData(where)
        if data is None or not data.hasFormat(CLIP_MARK):
            return False
        board.clear(where)
        return True

    def _clipboard_left_clean(self) -> bool:
        """For closing: there is no later, so it waits here, three seconds at most."""
        end, looks = time.monotonic() + 3, 0
        while self._uncopy(insist=looks > 3) and time.monotonic() < end:
            looks += 1
            time.sleep(0.1)
        clean = not self._clip
        self._clip.clear()
        return clean

    def _forget_password(self):
        self._generated_pw = ""
        self._generated_saved = False
        self.pw1.wipe()
        self.pw2.wipe()
        if self._shown_for_generated:          # "Show password" was switched on by Generate, not by the user
            self._shown_for_generated = False
            self.show_pw.setChecked(False)

    def _confirm_password_saved(self) -> bool:
        return ui.ConfirmDialog(
            "Did you save the password?", "This password was generated a moment ago and exists nowhere else.",
            "Save it in a password manager, or write it down, before you continue. It is cleared from this window "
            "when the job finishes well, and also if you change mode or close the window. Without it nobody can "
            "open the encrypted files.", go="I saved it", back="Go back", parent=self).ask()

    def _after_changed(self):
        destructive = self.cmb_after.currentData() != "keep"
        if destructive:
            self.chk_verify.setChecked(True)
        self.chk_verify.setEnabled(not destructive)
        self._refresh_more()

    def _confirm_remove_originals(self, after: str) -> bool:
        if after == "trash":
            return ui.ConfirmDialog(
                f"Move the originals to the {TRASH_NAME}?",
                f"Each original goes to the {TRASH_NAME} once its encrypted copy was written and checked.",
                f"You can still restore it from the {TRASH_NAME} until you empty it. Without the password the "
                "encrypted copy cannot be opened.", go="Encrypt and move", danger=True, parent=self).ask()
        extra = ("\n\nOverwriting is best-effort: on SSDs, USB sticks, synced folders and snapshots, old copies of "
                 "the data can remain. For real protection use full-disk encryption." if after == "wipe" else "")
        return ui.ConfirmDialog(
            "Remove the originals?",
            "The originals will be removed permanently once their encrypted copies were written and checked.",
            "The check decrypts the new file completely and compares it with the original, but it cannot know "
            "whether the file will survive an upload. Safest: keep the originals, upload, run Verify on the "
            "uploaded copy, then delete them yourself." + extra, go="Encrypt and remove", danger=True,
            tick="I remember the password and have a second copy or a backup", parent=self).ask()

    def _confirm_stop(self) -> bool:
        return ui.ConfirmDialog(
            "Stop and quit?", "A job is still running.",
            "What is finished stays as it is. What is half done is removed and, if something cannot be, the window "
            "says where it is. It closes as soon as it is safe to stop, or stays open if there is something you should "
            "read first.", go="Stop and quit",
            back="Keep going", danger=True, parent=self).ask()

    def _out_changed(self):
        mode = self.mode
        if mode not in self.out_folders:
            return
        if self.cmb_out.currentData() == "custom" and not self.out_folders[mode]:
            self.pick_out_folder()
            if not self.out_folders[mode]:      # none was chosen: back to what it said before
                self.cmb_out.setCurrentIndex(self.cmb_out.findData("same"))
                return
        self.out_choice[mode] = self.cmb_out.currentData()
        self._show_new_destination()

    def pick_out_folder(self):
        mode = self.mode
        if mode not in self.out_folders:
            return
        self._drop_start()
        with ui.no_drops_in_choosers():
            path = QFileDialog.getExistingDirectory(self, "Choose where to save", self.out_folders[mode])
        if path:
            self.out_folders[mode] = os.path.normpath(path)
        self._show_new_destination()

    def _show_new_destination(self):
        """The person has just changed it: if it seems to be uploaded that has to be in view, also in a low window."""
        self._show_destination()
        if self.cloud_note.isVisible():         # once it has its place
            QTimer.singleShot(0, self, lambda: self.scroll.ensureWidgetVisible(self.cloud_note))

    # -- status helpers --
    def flash(self, text: str, kind: str = "muted"):
        ui.set_label_state(self.status, {"ok": "ok", "warn": "warning", "err": "error"}.get(kind, ""))
        self.status.set_lines(text)
        if kind == "err" and text:         # it appears far from the keyboard focus: a screen reader has to be told
            QAccessible.updateAccessibility(QAccessibleEvent(self.status, QAccessible.Event.Alert))

    def append_log(self, msg: str):
        self.log.appendPlainText(clean_text(msg))

    def _drop_old_details(self):
        """What Details said about a list that is gone goes when the next job starts."""
        if self._old_lines >= self.log.blockCount():
            self.log.clear()
        elif self._old_lines:
            old = QTextCursor(self.log.document())
            old.movePosition(QTextCursor.MoveOperation.NextBlock, QTextCursor.MoveMode.KeepAnchor, self._old_lines)
            old.removeSelectedText()
        self._old_lines = 0

    def open_output(self):
        """Opens the folder the results are in. The separator at the end is needed: without it Windows can take
        "Photos" for "Photos.exe", if somebody put one next to it, and run it."""
        if self.last_output_dir and os.path.isdir(self.last_output_dir):
            QDesktopServices.openUrl(QUrl.fromLocalFile(os.path.join(self.last_output_dir, "")))
        else:
            self.flash(f"The folder is no longer there: {quoted(self.last_output_dir)}", "err")

    # -- run --
    def on_start(self):
        self._drop_start()
        jobs = [j for j in self.jobs if not j.finished()]
        if self.worker is not None or not jobs:
            if self.jobs and self.worker is None:
                self.flash("Everything in the list is finished. To repeat something, add it again.", "muted")
            return
        enc = self.mode == "encrypt"
        pw = self.pw1.text()
        if not pw:
            self.flash("Enter a password first.", "err")
            self.pw1.setFocus()
            return
        if enc:
            if pw != self.pw2.text():
                self.flash("The two passwords don't match.", "err")
                self.pw2.setFocus()
                return
            _ent, ok = core.password_strength(pw)
            if not ok and not self.weak_chk.isChecked():
                self.flash("That password is too weak. Generate one, use six or more random words, or tick “Use this "
                           "weak password anyway”.", "err")
                self.pw1.setFocus()
                return
            ext, ext_err = self._ext_state()
            if ext_err:
                self.flash(ext_err, "err")
                self._ext_flash = self.status._full
                self.more.set_expanded(True)       # the field cannot be corrected, or take the focus, while hidden
                self.ext_edit.setFocus()
                return
        out_dir = None
        if self.mode != "verify" and self.cmb_out.currentData() == "custom":
            out_dir = self.out_folders[self.mode]
            if not self._show_destination():
                self.flash(f"The folder to save to is not available: {quoted(out_dir)}" if out_dir
                           else "Choose a folder to save to.", "err")
                self.scroll.ensureWidgetVisible(self.out_note)
                return
        # Before the questions, which can wait for long: it remembers which folder the person is seeing now.
        run_paths = self._run_paths(out_dir)
        if enc:
            if pw == self._generated_pw and not self._generated_saved:
                if not self._confirm_password_saved():
                    return
                self._generated_saved = True
            after = self.cmb_after.currentData()
            if after != "keep" and not self._confirm_remove_originals(after):
                return
        keyfile, kf_err = self._keyfile_for_run(jobs)
        if kf_err:
            self._keyfile_error(kf_err)
            return
        if not self._agree_to_upload(jobs):
            return
        if self.worker is not None:         # started while a question was open: never two jobs
            return

        opts = core.EncryptOptions(
            kdf_profile=self.level.value(),
            compression=None if self.cmb_comp.currentData() == "auto" else self.cmb_comp.currentData(),   # None: the level's
            verify=self.chk_verify.isChecked(), after=self.cmb_after.currentData(),
            overwrite=self.cmb_over.currentData(), keyfile=keyfile if enc else None,
            extension=self._ext_state()[0] or core.DEFAULT_EXTENSION,
            hide_name=enc and self.chk_hide.isChecked())
        if enc:
            self._remember_ext(opts.extension)
        self.batch, self.row_frac, self._done, self._at = jobs, [0.0] * len(jobs), 0.0, -1
        for j in jobs:
            j.forget()
            j.row.reset("Waiting")
        self.overall.setValue(0)
        self.banner.hide()
        self._drop_old_details()
        self.worker = Worker(self.mode, [j.path for j in jobs], pw, out_dir, opts,
                             self.cmb_over.currentData(), self._known_exts(), keyfile=keyfile,
                             salvage=self.mode == "decrypt" and self.chk_salvage.isChecked(), run_paths=run_paths)
        self.worker.row_update.connect(self.on_row_update)
        self.worker.notes.connect(self._remember_notes)
        self.worker.log.connect(self.append_log)
        self.worker.result.connect(self._remember_result)
        self.worker.summary.connect(self.on_summary)
        self.worker.finished.connect(self._worker_ended)
        self._shown_for_generated = False
        self.show_pw.setChecked(False)      # a job can take long, and the password would be on the screen all the time
        self.set_busy(True)
        self.worker.start()
        if not (self.worker.isRunning() or self.worker.isFinished()):       # Qt only writes it to the console
            worker, self.worker = self.worker, None
            worker.password = ""
            worker.deleteLater()
            for j in jobs:
                j.row.reset()
            self.set_busy(False)
            self.flash("The job could not start, and nothing was done. Close other programs and try again.", "err")

    def _run_paths(self, folder: str | None) -> core.RunPaths:
        """What "Replace it" must leave alone in the next run, and the folder it saves to. A run does not know the
        results of the ones before, and any of them can be the only copy of something. Only a new version of the same
        item can take the place of the old one, if its original is still there: with its source_id the engine sees
        whether it is still that one, and not another that was saved with its name."""
        keep = [j.path for j in self.jobs] + [self.kf_path] * bool(self.kf_path)
        keep += [output for _source, original, output, _id in self._made if original != "kept"]
        return core.RunPaths(keep, [(output, source, source_id) for source, original, output, source_id in self._made
                                    if original == "kept"], folder)

    def on_cancel(self):
        if self.worker:
            self.worker.cancel.set()
            self._leave_cancel()
            self.cancel_btn.setEnabled(False)
            self.cancel_btn.setText("Stopping…")
            self.flash("Stopping…")

    def _leave_cancel(self):
        """When it goes, Qt would give the focus to whatever comes next. In the list, a key pressed too late does
        nothing."""
        if self.focusWidget() is self.cancel_btn:
            self.list.setFocus(self._how(self.cancel_btn))

    @staticmethod
    def _how(before) -> Qt.FocusReason:
        """How to pass the focus on: whoever uses the keyboard sees where it goes. (If it was in a password field,
        which has no ring, it was the Enter key.)"""
        return Qt.FocusReason.TabFocusReason if getattr(before, "_ring", True) else Qt.FocusReason.OtherFocusReason

    def _remember_notes(self, idx: int, notes: list):
        self.batch[idx].notes = notes

    def _remember_result(self, idx: int, r: core.Result):
        job = self.batch[idx]
        job.original, job.output, job.stopped, job.replaced = _fate(r), r.output, r.interrupted, _took_its_place(r)
        job.replaced_encrypted = r.replaced_encrypted
        job.out_dir = self.worker.out_dir or "" if self.worker is not None else ""
        if r.output:
            self._made.append((job.path, job.original, r.output, r.source_id))

    def set_busy(self, busy: bool):
        how = self._how(self.focusWidget())
        self._leave_cancel()
        self.panel.setEnabled(not busy)
        self.mode_sel.setEnabled(not busy)
        self.add_files_btn.setEnabled(not busy)
        self.add_folder_btn.setEnabled(not busy)
        self.drop.setAcceptDrops(not busy)
        self.overall.setVisible(busy)
        self.start_btn.setVisible(not busy)
        self.cancel_btn.setVisible(busy)
        self.cancel_btn.setEnabled(True)
        self.cancel_btn.setText("Cancel")
        for j in self.jobs:
            j.row.set_busy(busy)
        self.refresh_queue()
        if busy:
            self.cancel_btn.setFocus(how)

    def on_row_update(self, idx, state, frac, text, detail):
        job, n = self.batch[idx], len(self.batch)
        job.row.set_state(state, text, frac, detail)
        before, self.row_frac[idx] = self.row_frac[idx], frac if state == "running" else 1.0
        self._done += self.row_frac[idx] - before
        self.overall.set_fraction(self._done / n)
        if state == "running":
            if self.worker is None or not self.worker.cancel.is_set():     # then it says "Stopping…"
                ui.set_label_state(self.status, "")
                self.status.setText(f"{MODES[self.mode][1]} {quoted(_name(job.path))}  ({idx + 1} of {n})")
            if idx != self._at:         # only then: in between, the person may be reading another part of the list
                self._at = idx
                self.list.scrollToItem(job.item)

    def on_summary(self, _done: int = 0, _failed: int = 0, died: bool = False):
        """The job has ended. How each item did is read from the rows."""
        worker, self.worker = self.worker, None
        if worker:
            worker.wait()
            worker.deleteLater()
        first = next((j for j in self.batch if j.notes), self.batch[self._at])
        self.list.setCurrentItem(first.item)            # which also brings it into view
        self.set_busy(False)
        ok, failed, skipped, cancelled, partial, stopped = _count_states(self.batch)
        parts = [f"{ok} verified" if self.mode == "verify" else f"{ok} done"]
        for n, what in ((stopped, "finished although you stopped it"),
                        (partial, "only partly recovered (see Details)"), (failed, "failed"), (skipped, "skipped"),
                        (cancelled, "cancelled")):
            if n:
                parts.append(f"{n} {what}")
        clean = not died and all(j.row.state == "ok" for j in self.batch)    # and nothing to check
        self.flash("Finished: " + ", ".join(parts) + ".", "err" if failed or partial else "ok" if clean else "warn")
        if clean:
            self._forget_password()
        self._show_result(died)
        self._must_see = died or any(j.notes or j.replaced or j.original not in ("", "kept") for j in self.batch)
        QApplication.alert(self)
        if self._closing:
            self._closing = False
            if not self._must_see:
                self.close()

    def _worker_ended(self):
        """The summary always comes before this. Without it the job died, and the window must not stay locked."""
        if self.worker is not None and self.worker.isFinished():
            self.append_log("The job ended unexpectedly.")
            lost = [j for j in self.batch if j.row.state in ("ready", "running")]
            for j in lost[1:]:
                j.row.set_state("skipped", "Not tried", 0.0, "The job ended before its turn.")
            if lost:            # it did them in order, so this is where it happened
                lost[0].notes = [core.Note("The job ended unexpectedly here. " + (
                    "Check that the original is still there before you try again." if self.mode == "encrypt"
                    else "You can try again."), _DIED)]
                lost[0].row.set_state("error", "Failed", 0.0, lost[0].notes[0])
            self.on_summary(died=True)

    def _show_result(self, died: bool):
        """The banner. It counts the whole list, because what an earlier job finished is still in it, and how it ended was
        said then. The rest is about this job."""
        n, done, enc = len(self.jobs), MODES[self.mode][2], self.mode == "encrypt"
        ok, failed, skipped, cancelled, partial, stopped = _count_states(self.jobs)
        ok += stopped
        to_check = died or any(j.notes for j in self.batch)

        def of(k: int) -> str:
            return _count(n) if k == n else f"{k} of {_count(n)}"

        kind, first = "warning", done
        if failed:
            kind, first = "error", "failed"
            title = f"None of the {n} items could be {done}" if failed == n > 1 else f"{of(failed)} could not be {done}"
        elif partial:
            first, title = "recovered in part", f"{of(partial)} could only be recovered in part"
        elif cancelled or any(j.stopped for j in self.batch):
            title = f"Stopped: {of(ok) if ok else 'nothing was'} {done}"
        elif skipped:
            first, title = "skipped", f"{of(skipped)} skipped"
        else:
            kind = "warning" if to_check or any(j.notes for j in self.jobs) else "success"
            title = f"{_count(ok)} {done}" + (", with something to check" if to_check else "")
        rest = [f"{k} {what}" for what, k in ((done, ok), ("recovered in part", partial), ("skipped", skipped),
                                              ("cancelled", cancelled)) if k and what != first]
        title += "; " * bool(rest) + ", ".join(rest)
        notes, told = self._banner_notes()
        lines = self._about_originals(told)         # first: it is never behind "There is more to read"
        if died:
            lost = [j for j in self.batch if any(_kind(note) == _DIED for note in j.notes)]
            lines.append((self._who(lost) + lost[0].notes[0] if lost else "The job ended unexpectedly.")
                         + " Look at every item in the list.")
        lines += notes + self._about_replaced()
        if any(j.original == "trashed" or j.replaced and not j.replaced_encrypted for j in self.jobs):
            what = "Anything else that" if any(j.replaced_encrypted for j in self.jobs) else "What"
            lines.append(f"{what} was moved to the {TRASH_NAME} can still be read there until you empty it.")
        made = [j for j in self.batch if j.output] or [j for j in self.jobs if j.output]
        self.last_output_dir = os.path.dirname(made[0].output) if made else ""
        if made:
            places = {j.out_dir for j in self.jobs if j.output}
            gone = any(j.original in _FATES for j in self.jobs)
            beside = ("next to the encrypted files" if not enc else
                      "in the folders the originals were in" if gone else "next to the originals")
            lines.append("Saved in more than one place: Details says where." if len(places) > 1
                         else f"Saved in {quoted(made[0].out_dir)}." if made[0].out_dir else f"Saved {beside}.")
        if kind == "success" and self.mode == "verify":
            lines.append("All the data is intact and the password is right. Nothing was written to disk.")
        if self.pw1.text():
            lines.append("The password is still here" + (
                "." if all(j.finished() for j in self.jobs) else ", so you can try again."))
        self.banner.show_result(kind, title, lines, "Show in folder" if self.last_output_dir else "", "open_folder")

    def _who(self, jobs: list) -> str:
        """In front of a sentence: which items it is about. Nothing if it is the whole list."""
        if len(jobs) == len(self.jobs):
            return ""
        return (quoted(_short(_name(jobs[0].path), 40)) if len(jobs) == 1 else _count(len(jobs))) + ": "

    def _about_originals(self, told: set) -> list:
        """What became of the originals, counted from the results: always all of them. `told`: the jobs with a note in
        the banner that already says it, with more detail. If it is only one, that is enough."""
        lines = []
        for fate, (one, several) in _FATES.items():
            jobs = [j for j in self.jobs if j.original == fate]
            if len(jobs) > 1 or jobs and jobs[0] not in told:
                lines.append(self._who(jobs) + one if len(jobs) == 1 else several.format(len(jobs)))
        return lines

    def _about_replaced(self) -> list:
        """The files whose place was taken, counted: first the encrypted ones, because emptying the bin can lose what they
        hold. Of the others, _show_result says that they can still be read there."""
        lines = []
        for encrypted in (True, False):
            jobs = [j for j in self.jobs if j.replaced and j.replaced_encrypted == encrypted]
            if len(jobs) > 1:
                lines.append(f"{len(jobs)} {'encrypted ' * encrypted}files that were already there were replaced. The "
                             f"old ones are in the {TRASH_NAME}." + encrypted * (
                                 " They may be the only copies of what they hold: check that before you empty it."))
            elif jobs:
                lines.append(f"{self._who(jobs)}Replaced the file that was already there: {quoted(jobs[0].output)}. The "
                             f"old {'encrypted file' if encrypted else 'one'} is in the {TRASH_NAME}."
                             + encrypted * f" {_ONLY_COPY}")
        return lines

    def _banner_notes(self, room: int = 2) -> tuple:
        """(lines, jobs they say all about the original of): the notes of every row, those of the last job first, and
        of them the gravest. One that several rows share is said once."""
        jobs_of: dict[tuple, list] = {}
        for j in self.jobs:
            for note in j.notes:
                if _kind(note) not in (_GONE_NOTE, _DIED):      # _about_originals and _show_result say those
                    jobs_of.setdefault((_kind(note), note), []).append(j)
        last = set(self.batch)
        notes = sorted(((note, jobs) for (_, note), jobs in jobs_of.items()),
                       key=lambda each: (last.isdisjoint(each[1]), _gravity(each[0])))
        # What was cut short is in the folder, and has nothing to do with the item during which it was found.
        lines = [("" if _kind(note) == "cut short" else self._who(jobs)) + note for note, jobs in notes[:room]]
        if len(notes) > room:
            lines.append(f"There is more to read in the list ({len(notes) - room}).")
        return lines, {j for note, jobs in notes[:room] for j in jobs if _kind(note) == _EARLIER_NOTE
                       or _kind(note) in _ABOUT_THE_ORIGINAL and j.original not in _GONE}

    def closeEvent(self, e):  # noqa: N802
        if self.worker is not None and not self._closing:
            # The job may end while the question is open. Closing then would hide that an original is gone.
            if not self._confirm_stop() or (self.worker is None and self._must_see):
                e.ignore()
                return
        if self.worker is not None:
            # Cutting it short could leave a file half erased: on_summary closes the window when it has ended.
            self._closing = True
            self.on_cancel()
            e.ignore()
            return
        if not self._clipboard_left_clean():
            self.flash(CLIP_KEPT, "err")        # closing again closes
            e.ignore()
            return
        self._save_settings()
        self._forget_password()
        e.accept()


def _selftest() -> int:
    """Tiny encrypt/decrypt round trip; exit code 0 = engine works (used to check the built exe)."""
    import shutil
    import tempfile
    d = tempfile.mkdtemp()
    try:
        data = os.urandom(300_000) + b"A" * 300_000
        src = os.path.join(d, "t.bin")
        with open(src, "wb") as f:
            f.write(data)
        pw = "selftest passphrase 123!"
        r = core.encrypt_path(src, d, pw, core.EncryptOptions(kdf_profile="light"))
        if core.verify_path(r.output, pw).out_size != len(data):
            return 1
        r2 = core.decrypt_path(r.output, os.path.join(d, "out"), pw)
        with open(r2.output, "rb") as f:
            if f.read() != data:
                return 1
        try:   # a header asking for absurd key settings must be refused before any work
            core.derive_key(pw, b"s" * 16, 999, 4194304, 255)
            return 1
        except core.FormatError:
            pass
        folder = os.path.join(d, "Folder")
        os.makedirs(os.path.join(folder, "sub"))
        with open(os.path.join(folder, "sub", "x.txt"), "w") as f:
            f.write("hello")
        r3 = core.encrypt_path(folder, d, pw, core.EncryptOptions(kdf_profile="light"))
        r4 = core.decrypt_path(r3.output, os.path.join(d, "out2"), pw)
        with open(os.path.join(r4.output, "sub", "x.txt")) as f:
            if f.read() != "hello":
                return 1
        kf = os.path.join(d, "t.encvkey")        # second factor: key file + password
        core.create_keyfile(kf, b"selftest")
        r5 = core.encrypt_path(src, os.path.join(d, "k"), pw, core.EncryptOptions(kdf_profile="light", keyfile=kf))
        try:
            core.verify_path(r5.output, pw)
            return 1                             # must not open without the key file
        except core.FormatError:
            pass
        r6 = core.decrypt_path(r5.output, os.path.join(d, "out3"), pw, keyfile=kf)
        with open(r6.output, "rb") as f:
            if f.read() != data:
                return 1
        r7 = core.encrypt_path(src, os.path.join(d, "h"), pw, core.EncryptOptions(kdf_profile="light", hide_name=True))
        if "t.bin" in os.path.basename(r7.output) or core.verify_path(r7.output, pw).names != ["t.bin"]:
            return 1                             # hidden name: random outside, real name inside
        r8 = core.decrypt_path(r7.output, os.path.join(d, "out4"), pw)
        with open(r8.output, "rb") as f:
            if os.path.basename(r8.output) != "t.bin" or f.read() != data:
                return 1
        with open(r.output, "rb") as f:          # a damaged file: nothing by default, a marked part with salvage
            blob = bytearray(f.read())
        blob[len(blob) * 2 // 3] ^= 0xFF
        bad = os.path.join(d, "bad.enc")
        with open(bad, "wb") as f:
            f.write(blob)
        try:
            core.decrypt_path(bad, os.path.join(d, "out5"), pw)
            return 1
        except (InvalidTag, ValueError):
            pass
        r9 = core.decrypt_path(bad, os.path.join(d, "out6"), pw, salvage=True)
        with open(r9.output, "rb") as f:
            part = f.read()
        return 0 if r9.partial and part and data.startswith(part) else 1
    except Exception:  # noqa: BLE001
        return 1
    finally:
        shutil.rmtree(d, ignore_errors=True)


def _set_logo():
    """The logo in the title bar, the taskbar and Alt+Tab, for every window. Never a reason not to start."""
    if sys.platform.startswith("win"):
        # Run with Python, the taskbar shows the icon of Python unless the app has a name of its own. The built .exe
        # has its icon already, and with a name its window would not join the button of a pinned shortcut, which has none.
        if not getattr(sys, "frozen", False):
            try:
                import ctypes
                ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("Cryptid.Cryptid")
            except (ImportError, AttributeError, OSError):
                pass
    else:           # how Linux desktops match a window with its cryptid.desktop, if there is one
        QGuiApplication.setDesktopFileName("cryptid")
    if os.path.isfile(LOGO):
        QApplication.setWindowIcon(QIcon(LOGO))


def _tell_setup():
    """While this mutex exists, the installer and the uninstaller know that Cryptid is open, and ask to close it: it
    could be removing an original. Windows lets go of it when the process ends, however it ends. Never a reason not to
    start."""
    if sys.platform.startswith("win"):
        try:
            import ctypes
            ctypes.windll.kernel32.CreateMutexW(None, False, OPEN_MUTEX)
        except (ImportError, AttributeError, OSError):
            pass


class Launch(NamedTuple):
    """What the command line asks for."""
    mode: str           # "encrypt", "decrypt" or, to open in the one of the last time, ""
    paths: list
    wrong: list         # (what, why) of what is neither an option nor a path
    only: str           # "--selftest" or "--version": no window


def read_command_line(args: list) -> Launch:
    """Which files to open, and in which mode. There is nothing else to ask for here: no way to start, to give a
    password or to change a setting. What is wrong is told in the window, and never a reason not to open it."""
    mode, paths, wrong, only, options, unknown = "", [], [], "", True, False
    for arg in args:
        if options and arg == "--":
            options = False
        elif options and arg in ("--selftest", "--version"):
            only = only or arg
        elif options and arg in ("--encrypt", "--decrypt"):
            if mode and mode != arg[2:]:
                wrong.append((arg, f"the mode is already --{mode}"))
            mode = mode or arg[2:]
        elif options and arg.startswith("-") and not os.path.lexists(arg):
            wrong.append((_NOT_SHOWN, "not an option of Cryptid"))         # -phunter2 is a password too
            unknown = True
        elif arg:
            path = _full_path(arg)
            if unknown and not os.path.lexists(path):
                continue        # it could be the value of that option, or part of it: a password can have spaces
            if path:
                paths.append(path)
            else:
                wrong.append((arg, "it does not exist"))
    if paths and not mode:
        mode = "decrypt" if all(core.is_encv_file(p) for p in paths) else "encrypt"
    return Launch(mode, paths, wrong, only)


def _full_path(arg: str) -> str:
    """The whole path, or "" if there is no way to know it."""
    if sys.platform.startswith("win") and arg.endswith('"'):
        arg = arg[:-1] + "\\"       # File Explorer writes the root of a drive as "D:\", and Windows reads \" as a quote
    try:
        # Before Python 3.13, isabs says yes to \folder\a.txt, which is in the drive of the current folder.
        whole = os.path.isabs(arg) and (os.path.splitdrive(arg)[0] or not sys.platform.startswith("win"))
        path = os.path.normpath(arg if whole else os.path.join(os.getcwd(), arg))
        return path if os.path.isabs(path) else os.path.abspath(path)       # D:name, in the current folder of D:
    except (OSError, ValueError):
        return ""


def _print_version():
    said = f"{APP_NAME} {core.APP_VERSION}"
    if sys.stdout is not None:
        print(said)
    elif sys.platform.startswith("win"):        # a program with windows has no output of its own: the terminal's, if any
        try:
            import ctypes
            if ctypes.windll.kernel32.AttachConsole(-1):
                with open("CONOUT$", "w", encoding="ascii") as terminal:
                    terminal.write(f"{said}\n")
        except (ImportError, AttributeError, OSError):
            pass


def main():
    launch = read_command_line(sys.argv[1:])
    if launch.only == "--selftest":
        sys.exit(_selftest())
    if launch.only == "--version":
        _print_version()
        sys.exit(0)
    app = QApplication(sys.argv[:1])        # without the rest: Qt has options of its own, which are not for a file name
    # Only the mode and the paths can go to a window that is open, so what is wrong needs one here.
    taken, place = handover.arrive(launch.mode, launch.paths if not launch.wrong else [])
    if taken:
        sys.exit(0)
    _tell_setup()
    _set_logo()             # before the window: the taskbar reads it when the window appears
    win = MainWindow()
    win.show()
    win.open_with(*launch[:3])
    if place is not None:
        place.serve(win)
    code = app.exec()
    if place is not None:
        place.close()
    sys.exit(code)


if __name__ == "__main__":
    main()
