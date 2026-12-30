"""
cryptid_core.py - ENCV v8 engine (no UI, no prompts, no sys.exit)

Pipeline: file/folder -> tar (folders only) -> zstd/lzma -> chunked AES-256-GCM -> .enc (or any extension)
Key derivation: Argon2id.

File format is IDENTICAL to the original Encrypt.py / Decrypt.py scripts (v8) this project grew out of, so every
.enc you already have keeps working. Differences are in behaviour only:

  * Decryption no longer loses data (the original Decrypt.py dropped up to one
    chunk of output while sniffing the first 512 bytes for a tar header).
  * The terminal chunk is always read and verified, also for folders.
  * Trailing bytes after the terminal chunk are rejected.
  * Single files that are themselves .tar archives are wrapped, so they are
    restored as files instead of being unpacked as folders.
  * Folder archives keep empty folders and file modification times.

Security model (what is trusted, and when):

  * Everything in the file header is UNTRUSTED until the first chunk authenticates,
    and the key derivation runs before that. So the Argon2 settings are checked
    against fixed ceilings (KDF_MAX_*) before any key is derived.
  * Everything after the header is authenticated chunk by chunk before it reaches
    the decompressor or the archive reader. A hostile archive therefore needs the
    password. Limits (see Limits) still bound what such an archive can do: bytes
    written, free disk space, entry count, name length/depth, header size, decoder
    memory, what is remembered of its folders, and the size an entry says it has.
  * Restoring uses an own extractor, not tarfile.extract: only regular files and
    folders, exclusive creation, no links, safe names, and private permissions (on Windows
    a file takes the ones of the folder it is in).
  * Temporary files are created exclusively with random names inside the target
    folder; finished files are published atomically and never replace anything
    unless "replace" was chosen. Even then the new file first gets a name of its own, and
    the old one goes to the recycle bin; where that is not possible, both stay. Never
    replaced: folders, links, key files, what the same run still has to read or has just
    written, an earlier result whose original is no longer the same item (RunPaths), and,
    when decrypting or when originals are being removed, encrypted files: one of them may
    be the only copy of what it holds.
  * Originals are only removed after the written file was decrypted again in full, as
    somebody who opens it would (the header it has on the disk, and the key worked out again
    from the password and the key file), and its SHA-256 matched the data that was read. Only
    what was encrypted is removed: whatever appeared or changed in the meantime stays, and
    links are never followed.
    Stopping (Cancel, Ctrl+C) takes effect between two files, never in the middle of one.
    It also stops if the encrypted file is no longer the one that was checked.

Since the first public version (the file format did not change):

  * The limits the restore step enforces (nesting depth, path length, entry count, total size)
    are now checked before encrypting, and the read-back check walks an archive with the same
    code that restores it. Before, a folder nested deeper than the restore limit, or one whose
    name looks like a drive letter ("C: backup"), encrypted and verified fine and then could
    not be decrypted.
  * Names the restoring system cannot store (a:b.txt, aux.txt or "name." on Windows, names that
    are too long) are renamed when restoring instead of making the whole restore fail.
  * Optional: hide the original name (random output name, real name stored inside), and
    recover the readable part of a damaged file (see decrypt_path(salvage=True)).

  Still true: restoring needs a destination whose path is short enough. A tree whose paths are
  already at the system's limit restores only into a folder with a shorter path than it came from.

Key file (optional second factor, like KeePass): the header's KDF id is 2 instead of 1.
The encryption key is HMAC-SHA256(key = digest of the key file, message = label + Argon2id output),
so opening a file needs the password AND the key file. Files without a key file stay
byte-for-byte compatible with the original scripts; files with one are refused by them
(unknown KDF id) rather than failing with a misleading "wrong password".
"""

from __future__ import annotations

import codecs
import hashlib
import hmac
import importlib.util
import io
import itertools
import json
import lzma
import math
import os
import re
import shutil
import signal
import struct
import tarfile
import threading
import time
import secrets
import stat
import string
import sys
import tempfile
import unicodedata
import errno
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, List, Optional

from argon2.exceptions import HashingError
from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

try:
    import zstandard as zstd
    ZSTD_AVAILABLE = True
except ImportError:  # falls back to the built-in lzma
    ZSTD_AVAILABLE = False


def _qt_available() -> bool:
    try:
        return importlib.util.find_spec("PySide6") is not None    # looks for it without importing it
    except (ImportError, ValueError):
        return False


def _recycle(path: str) -> str:
    """Move `path` to the Windows Recycle Bin, or fail. Returns where it is now.

    Send2Trash is not used on Windows: without pywin32 it deletes for good, and says nothing, where
    there is no bin (USB sticks, network drives, a bin that is switched off). Qt stops instead.
    """
    from PySide6.QtCore import QFile    # only here: the engine has to work without PySide6
    f = QFile(path)
    if not f.moveToTrash():
        raise OSError(f.errorString() or "Windows refused")
    return f.fileName()


if os.name == "nt":
    _send2trash = _recycle
    TRASH_AVAILABLE = _qt_available()
    _TRASH_NAME, _TRASH_NEEDS = "Recycle Bin", "PySide6"
else:
    _TRASH_NAME, _TRASH_NEEDS = "Trash", "send2trash"
    try:
        from send2trash import send2trash as _send2trash
        TRASH_AVAILABLE = True
    except Exception:  # not installed, or no trash support on this system
        _send2trash = None
        TRASH_AVAILABLE = False


# The version of the app. It has nothing to do with the one of the format (FORMAT_VERSION). Keep it as a literal, on a
# line of its own, so that other programs can read it as text.
APP_VERSION = "1.0.0"

# -- Format constants (must match the original scripts) ------------------------
KDF_ARGON2ID = 1
KDF_ARGON2ID_KEYFILE = 2   # same Argon2id, then mixed with a key file (Cryptid only; the old scripts refuse it)
CIPHER_AES_GCM = 1

COMPRESS_NONE = 0
COMPRESS_ZSTD = 1
COMPRESS_LZMA = 2
COMPRESS_NAMES = {0: "none", 1: "zstd", 2: "lzma"}

FORMAT_MAGIC = b"ENCV"
FORMAT_VERSION = 8
CHUNK_SIZE = 512 * 1024
CHUNK_SIZE_SMALL = 64 * 1024
TAG_SIZE = 16
CHUNK_LEN_SIZE = 4
NONCE_PREFIX_LEN = 4
TERMINAL_COUNTER = 0xFFFF_FFFF_FFFF_FFFF
HEADER_SIZE = 4 + 1 + 1 + 1 + 1 + 4 + 4 + 4 + 4 + 16 + 4 + 8  # 52 bytes

MAX_ORIG_SIZE = 1024 ** 4      # 1 TiB: the largest original this format version restores

KDF_MIN_TIME_COST = 2
KDF_MIN_MEMORY_COST = 19456

# Ceilings for the Argon2id settings read from a file header. The header is not
# authenticated yet when the key is derived, so anyone able to edit the file could
# otherwise ask for 4 GiB x 999 passes. Published versions refuse anything above them, so
# they are also the most this app may write: the "max" profile uses all the passes and memory.
KDF_MAX_TIME_COST = 6
KDF_MAX_MEMORY_COST = 512 * 1024    # KiB = 512 MiB
KDF_MAX_PARALLELISM = 8

AUTOTUNE_CACHE = Path.home() / ".config" / "encv" / "argon2.json"

_CORES = os.cpu_count() or 1
KDF_PROFILES = {
    "strong": {"time_cost": 3, "memory_cost": 131072, "parallelism": min(4, _CORES)},
    "light":  {"time_cost": 2, "memory_cost": 32768,  "parallelism": min(2, _CORES)},
    "max":    {"time_cost": 6, "memory_cost": 524288, "parallelism": min(4, _CORES)},
}


@dataclass(frozen=True)
class Level:
    """A protection level, as the window and the command line offer it. LEVELS is the only definition."""
    value: str          # its key in KDF_PROFILES, and what EncryptOptions.kdf_profile takes
    title: str          # what the person reads (in lower case on the command line)
    compression: str    # used unless the person chose another one

    @property
    def memory_mb(self) -> int:
        """Memory needed to encrypt, and again every time the file is opened."""
        return KDF_PROFILES[self.value]["memory_cost"] // 1024


LEVELS = (
    Level("light", "Fast", "fast"),
    Level("strong", "Balanced", "auto"),
    Level("max", "Maximum", "auto"),
)
DEFAULT_LEVEL = "max"

# Extensions that are already compressed: zstd would burn CPU for nothing.
INCOMPRESSIBLE_EXT = {
    ".zip", ".7z", ".rar", ".gz", ".bz2", ".xz", ".zst", ".tgz", ".lz4",
    ".jpg", ".jpeg", ".png", ".webp", ".heic", ".avif", ".gif",
    ".mp4", ".mkv", ".mov", ".avi", ".webm", ".m4v",
    ".mp3", ".aac", ".m4a", ".ogg", ".opus", ".flac",
    ".docx", ".xlsx", ".pptx", ".odt", ".jar", ".apk",
}


# -- Output file extension -----------------------------------------------------
DEFAULT_EXTENSION = "enc"
MAX_EXTENSION_LEN = 16
# Names that would make an encrypted blob look like a program or script.
BLOCKED_EXTENSIONS = {
    "exe", "com", "bat", "cmd", "scr", "msi", "dll", "lnk", "pif", "ps1", "vbs", "vbe",
    "js", "jse", "wsf", "hta", "reg", "jar", "sh", "app", "apk",
}


def clean_extension(raw: str) -> str:
    """Normalise what the user typed ('.Vault ' -> 'vault'). Empty means the default, 'enc'.

    Raises ValueError with a message that can be shown as-is.
    """
    ext = (raw or "").strip().lstrip(".").strip().lower()
    if not ext:
        return DEFAULT_EXTENSION
    if len(ext) > MAX_EXTENSION_LEN:
        raise ValueError(f"Use at most {MAX_EXTENSION_LEN} characters.")
    if not all(c.isascii() and (c.isalnum() or c in "-_") for c in ext):
        raise ValueError("Use only letters, numbers, - and _ (no dots or spaces).")
    if ext in BLOCKED_EXTENSIONS:
        raise ValueError(f".{ext} could be mistaken for a program. Pick another extension.")
    return ext


# -- Exceptions / hooks --------------------------------------------------------

class Cancelled(Exception):
    pass


class Skipped(Exception):
    pass


class AlreadyEncrypted(Skipped):
    pass


class FormatError(ValueError):
    pass


class LimitExceeded(ValueError):
    """An archive went beyond one of the safety limits (size, entries, disk space...)."""


class SourceReadError(ValueError):
    """The encrypted file itself could not be read (a bad sector, a network drive that dropped)."""


class NotEnoughMemory(RuntimeError):
    """The key derivation did not get the memory it needs."""


class _Erased(OSError):
    """A wipe that failed once it had begun: the file is still there, but what it held is not."""
    whole = True        # False: it stopped during the first pass, so only a part is erased


class _Superseded(OSError):
    """A wipe that erased everything, and then found something new in the place of the file."""


class Hooks:
    """Cancel flag + throttled progress + log, shared by one job."""

    def __init__(self, cancel: Optional[threading.Event] = None,
                 progress: Optional[Callable[[float, str], None]] = None,
                 log: Optional[Callable[[str], None]] = None):
        self.cancel = cancel or threading.Event()
        self._progress = progress
        self._log = log
        self.start_job()

    def start_job(self):
        """The engine calls it when a job starts."""
        self._last = 0.0
        self.finished = False           # there is a finished file: nothing may turn the job into a failure any more
        self.left: List[str] = []       # unfinished files or folders that could not be removed
        self.trouble = ""               # why `progress` or `log` failed once the file was finished

    def _tell(self, callback: Callable, *args):
        try:
            callback(*args)
        except (Cancelled, KeyboardInterrupt):
            if not self.finished:
                raise
            self.cancel.set()
        except Exception as e:  # noqa: BLE001
            if not self.finished:
                raise
            self.trouble = _why(e)

    def check(self):
        if self.cancel.is_set():
            raise Cancelled()

    def progress(self, frac: float, stage: str, force: bool = False):
        if not self._progress:
            return
        now = time.monotonic()
        if force or now - self._last >= 0.05:
            self._last = now
            self._tell(self._progress, min(max(frac, 0.0), 1.0), stage)

    def log(self, msg: str):
        if self._log:
            self._tell(self._log, msg)


class Note(str):
    """One of Result.warnings: a sentence for the person and, in `kind`, what it is about.

    `kind` is for whoever shows some of them apart: the sentences carry names somebody else chose, which can
    imitate any text. A copy made from it (str(note), note.strip()...) is a plain text without `kind`. The kinds:

    left out: something is not in the encrypted file. secret inside: the key or password file in use is.
    changed: the source changed while it was read, or something new was saved in its place. original kept,
    partly removed, erased, not removed, vanished, unconfirmed (it left its place, but nobody knows if it is
    in the bin), not overwritten, wipe caveat: about the original. replaced, not replaced, replaced
    unconfirmed: about the file that was already there. leftover: something that could not be removed.
    cut short: unfinished items of an earlier run are in the folder to save to, and may be readable.
    after the end: an error once the file was finished. key file unused, weak key, damaged, items together,
    inside: about an encrypted file being read. not marked: what was restored lacks the mark of what comes from
    the Internet. key file altered: an editor saved the key file again. more: others were left out.
    """
    kind: str

    def __new__(cls, text: str, kind: str = ""):
        note = super().__new__(cls, text)
        note.kind = kind
        return note


@dataclass
class EncryptOptions:
    kdf_profile: str = DEFAULT_LEVEL     # the value of one of LEVELS, or auto (tuned to this computer)
    compression: Optional[str] = None    # auto | fast | lzma | none; None = the one that goes with the level
    verify: bool = True
    keyfile: Optional[str] = None   # path of a key file: required together with the password to open the result
    after: str = "keep"             # keep | trash | delete | wipe
    overwrite: str = "rename"       # rename | overwrite (the old file goes to the bin, see _publish_file) | skip
    extension: str = DEFAULT_EXTENSION   # file extension of the encrypted file, without the dot
    hide_name: bool = False         # random output name; the real name is stored inside and restored on decrypt
    password_file: Optional[str] = None   # where the password was read from, if a file: never removed with an original


@dataclass
class Result:
    output: str = ""
    in_size: int = 0
    out_size: int = 0
    files: int = 0          # verify: regular files found inside a folder archive
    folders: int = 0        # verify: folders found inside a folder archive
    is_folder: bool = False  # verify: the archive holds a folder, not a single file
    # encrypt: what happened to the original: kept | trashed | deleted | wiped | partly removed, or unknown if removing
    # it ended in an unexpected error and it is no longer as it was. See `taken` too.
    original: str = ""
    names: List[str] = field(default_factory=list)   # verify/decrypt: top-level names stored inside an archive
    partial: bool = False    # decrypt(salvage=True): the file is damaged, only the readable part was restored
    interrupted: bool = False   # encrypt: asked to stop once the encrypted file was finished; see `original`
    unconfirmed: bool = False   # encrypt: `original` is trashed, but nobody could confirm that it is in the bin
    # encrypt: files of the original that somebody else moved or removed before their turn. At least 1 if nothing was
    # left of it, also if it only had empty folders.
    vanished: int = 0
    replaced: str = ""       # the path of the file that was already there, if it left its place for the bin
    replaced_unconfirmed: bool = False   # and nobody could confirm that it is there; `output` has another name then
    # and it was an encrypted file (or could not be read to tell). It may be the only copy of what it holds, so whoever
    # tells the person about the bin has to say it, and never that it is only something to empty.
    replaced_encrypted: bool = False
    warnings: List[str] = field(default_factory=list)       # each one from the engine is a Note
    # encrypt: what somebody else had taken from the original when it was going to be removed. With `original` it says
    # what is left. kept and "": all of it. kept and "part": the rest. kept and "all": nothing, it no longer exists.
    taken: str = ""
    # encrypt: which item was read, for RunPaths(results=) in a later run: see _item_id. None if it cannot be told.
    source_id: Optional[tuple] = None

    def warn(self, text: str, kind: str):
        self.warnings.append(Note(one_line(text), kind))


# -- Small helpers -------------------------------------------------------------

# Marks that change the direction in which a text is read: with them "fdp.exe" can look like "exe.pdf".
_TURNS_TEXT = set("\u061c\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")


def one_line(text: str) -> str:
    """One line that says what it seems to say: names and paths can carry line breaks, orders for the terminal and
    marks that reverse the text. Those are written as codes; accents and other alphabets stay."""
    return "".join(c.encode("unicode_escape").decode("ascii")
                   if c in _TURNS_TEXT or unicodedata.category(c) in ("Cc", "Cs", "Zl", "Zp") else c for c in str(text))


def _show(name: str, n: int = 120) -> str:
    """A name somebody else may have chosen, safe to show and in at most `n` characters. What goes is the middle: the
    end has the extension, which says whether it is a program."""
    s = one_line(name if len(name) <= 2 * n else name[:n] + name[-n:])      # an archive can hold names of a megabyte
    return s if len(s) <= n else s[:n // 2 - 3] + " ... " + s[-(n // 2 - 2):]


def quoted(text: str) -> str:
    """A name or a path inside a sentence. Whoever chose it can have written a sentence of their own, so it always goes
    between quotes that it cannot close."""
    s = one_line(text)
    return f"'{s}'" if "'" not in s else "\u201c" + s.replace("\u201c", '"').replace("\u201d", '"') + "\u201d"


def _why(e: BaseException) -> str:
    """The reason of an error, to put it inside a sentence."""
    return (getattr(e, "strerror", None) or str(e) or type(e).__name__).rstrip(".")


def size_str(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024:
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} PB"


def read_magic(path: str) -> bytes:
    with open(path, "rb") as f:
        return f.read(4)


def is_encv_file(path: str) -> bool:
    try:
        return os.path.isfile(path) and read_magic(path) == FORMAT_MAGIC
    except OSError:
        return False


_NAME_SURROGATE = 0x20000000    # bit of a Windows reparse tag: "this only stands for another file or folder"


def is_link(path: str, st: Optional[os.stat_result] = None) -> bool:
    """True for a symbolic link and, on Windows, for a junction or a drive mounted in a folder.

    os.path.islink says False for junctions and os.walk enters them, so everything that walks or
    removes folders asks here. OneDrive files are reparse points too, but they do not stand for
    something else (the bit is clear): they are normal files.
    """
    if st is None:
        try:
            st = os.lstat(path)
        except (OSError, ValueError):
            return False
    if stat.S_ISLNK(st.st_mode):
        return True
    return bool(getattr(st, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
                and getattr(st, "st_reparse_tag", 0) & _NAME_SURROGATE)


def encrypted_files_in(folder: str, links: Optional[List[str]] = None,
                       unreadable: Optional[List[str]] = None) -> List[str]:
    """Every encrypted file below `folder`. Links are not followed; the ones left out are added to `links`.
    Files and folders that could not be read, so nobody knows what they are, are added to `unreadable`."""
    out: List[str] = []
    links = [] if links is None else links
    unreadable = [] if unreadable is None else unreadable
    for root, dirs, files in os.walk(folder, onerror=lambda e: unreadable.append(e.filename or folder)):
        keep = []
        for d in dirs:
            if is_link(os.path.join(root, d)):       # os.walk would enter a junction
                links.append(os.path.join(root, d))
            else:
                keep.append(d)
        dirs[:] = keep
        for f in sorted(files):
            full = os.path.join(root, f)
            try:
                if not stat.S_ISREG(os.stat(full).st_mode) or read_magic(full) != FORMAT_MAGIC:
                    continue
            except FileNotFoundError:                # a link that leads nowhere, or gone since it was listed
                continue
            except (OSError, ValueError):
                unreadable.append(full)
                continue
            (links if is_link(full) else out).append(full)
    return out


def _need_source(path: str, file_only: bool = False):
    if not os.path.exists(path):
        raise FileNotFoundError(f"{quoted(path)} cannot be found. Was it moved or renamed, or is its drive not "
                                "connected?")
    if file_only and not os.path.isfile(path):
        raise ValueError(f"{quoted(path)} is not a file. Choose the encrypted file itself.")


def _looks_like_tar(path: str) -> bool:
    """An error is not a no: a .tar that is not wrapped comes back as a folder, not as the file it was."""
    with open(path, "rb") as f:
        head = f.read(512)
    return len(head) >= 262 and head[257:262] == b"ustar"


MIN_PASSWORD_LEN = 16
MIN_PASSWORD_BITS = 50

# What people actually type. Each of these counts as one guess-list entry, not as random letters.
_COMMON_WORDS = sorted((
    "password", "passwort", "contrasena", "contraseña", "qwerty", "qwertz", "azerty", "letmein", "welcome",
    "admin", "administrator", "login", "master", "dragon", "monkey", "iloveyou", "teamo", "secret", "secreto",
    "football", "baseball", "princess", "sunshine", "shadow", "superman", "batman", "trustno", "hello",
    "hola", "freedom", "whatever", "starwars", "pokemon", "computer", "internet", "michael", "jordan",
    "summer", "winter", "spring", "autumn", "love", "god", "test", "guest", "root", "user", "default",
    "changeme", "cryptid", "encrypt", "abc", "asdf", "zxcv", "pass", "key", "enc",
), key=len, reverse=True)
_KEY_ROWS = ("1234567890", "qwertyuiop", "asdfghjkl", "zxcvbnm", "qwertzuiop", "azertyuiop",
             "1qaz2wsx3edc4rfv5tgb6yhn7ujm", "zaq1xsw2cde3vfr4bgt5nhy6mju7")     # rows, then columns
_PW_ANALYSED = 128      # characters looked at: more cannot change the verdict, and the search is not linear
_LEET = str.maketrans("013457@$!", "oleastasi")
_SEPARATORS = " -_.,"

# There is no dictionary here, so words are told from random letters by their pairs. After each letter, the ones that
# follow it most often in English, Spanish, French, German, Italian and Portuguese, inside a word or from one word to the
# next: 201 of the 676 pairs. In a text more than eight pairs in ten are among them; in random letters, three.
_FOLLOWS = {
    "a": "bcdgilmnprstuvy", "b": "aeiloruy", "c": "aehikortu", "d": "aeior", "e": "abcdefgilmnprstuvwxyz",
    "f": "aeiou", "g": "aehioru", "h": "aeiot", "i": "acdefglmnorstvz", "j": "eo", "k": "e", "l": "adeilouy",
    "m": "aeiopuy", "n": "acdegiknostu", "o": "bcdeflmnoprstuwy", "p": "aelopr", "q": "u", "r": "acdegimnorstuy",
    "s": "acehiopstu", "t": "aehiorstuy", "u": "aceilmnrst", "v": "aeio", "w": "aehio", "x": "", "y": "aeos",
    "z": "a"}
# Short words that every sentence is full of, and that hardly ever come up when words are chosen at random.
_FILLERS = frozenset((
    "the and you for are my me is to of in it on at be we he so que los las una con por mis tus sus mi tu te se la lo "
    "el le de del en un es no si al su les des est et je il der die das ein und ist ich per che com uma").split())
_YEAR = re.compile(r"(?<!\d)(?:\d{4})?(?:19|20)\d\d(?!\d)")     # 1987, also after a day and a month: 28031987


def _word_runs(text: str, typed: str, share: float) -> dict:
    """The runs of letters that read like words, as {where it starts: (length, bits)}: `share` of their pairs, or more,
    have to be common ones, and at least half has to be letters in what was `typed`. A run is worth 7 bits and 1 more
    for each letter: for one word, as much as choosing it from a list of some thousands; for several stuck together,
    what each further letter of a sentence adds. A small word on its own (one or two letters, or one of _FILLERS) is
    worth 4: there are few, and a sentence is full of them."""
    runs = {}
    for run in re.finditer(r"[^\W\d_\u2e80-\U0010ffff]+", text):    # from 2e80 on (Chinese...) a letter is a syllable
        word, start, end = run[0], run.start(), run.end()
        common = sum(b in _FOLLOWS.get(a, b) for a, b in zip(word, word[1:]))   # other alphabets are always common
        by_itself = text[max(start - 1, 0):start] in _SEPARATORS and text[end:end + 1] in _SEPARATORS   # or at an end
        letters = 2 * sum(map(str.isalpha, typed[start:end])) >= len(word)
        if by_itself and (word in _FILLERS or len(word) < 3 and letters):
            runs[start] = len(word), 4.0
        elif len(word) >= 3 and common >= share * (len(word) - 1) and letters:
            runs[start] = len(word), 7.0 + len(word)
    return runs


def _run_bits(length: int) -> float:
    """What a repeat, a sequence or a keyboard walk is worth: where it starts and how long it is."""
    return 6.0 + 2.0 * math.log2(length)


def _patterns_at(low: str, plain: str, i: int) -> list:
    """The predictable stretches that start at i, as (length, bits)."""
    found = []
    for w in _COMMON_WORDS:                          # a word from every cracking list (also with l33t letters)
        if low.startswith(w, i) or plain.startswith(w, i):
            found.append((len(w), 10.0))
            break                                    # sorted longest first
    year = _YEAR.match(low, i)
    if year:
        found.append((len(year[0]), 6.0 if len(year[0]) == 4 else 14.0))
    n = len(low)
    j = i + 1                                        # the same character again, or abc / 321
    if j < n:
        step = ord(low[j]) - ord(low[i])
        if step in (0, 1, -1):
            while j < n and ord(low[j]) - ord(low[j - 1]) == step:
                j += 1
            if j - i >= 3:
                found.append((j - i, _run_bits(j - i)))
    for row in _KEY_ROWS:                            # a walk along the keyboard, either direction
        for r in (row, row[::-1]):
            k = r.find(low[i])
            if k < 0:
                continue
            m = 1
            while i + m < n and k + m < len(r) and low[i + m] == r[k + m]:
                m += 1
            if m >= 3:
                found.append((m, _run_bits(m)))
    m = min(n - i, i, 32)                            # something already typed earlier in the password
    while m >= 3:
        if low[i:i + m] in low[:i]:
            found.append((m, 4.0))
            break
        m -= 1
    return found


def password_feedback(password: str):
    """(estimated_bits, acceptable, hint). The hint says what is wrong, or "" if nothing is.

    An estimate, not a proof: a password is worth the cheapest way to put it together. A character on its own counts as
    chosen at random among the kinds in use, as in the original script; words, dates, repeats (aaaa), sequences (1234,
    abcd), keyboard walks (qwerty) and repeated blocks (hunterhunter) count for much less, and separators for nothing:
    neither for themselves nor as one more kind of character.

    Without a dictionary, a sentence with spaces cannot be told from as many words chosen at random, except by the
    smallest words it is full of (_FILLERS). Two or three names and a year do not pass; four or five long words do.
    """
    if not password:
        return 0.0, False, ""
    text = unicodedata.normalize("NFD", password[:_PW_ANALYSED])                # an accent does not make it stronger
    text = unicodedata.normalize("NFC", "".join(c for c in text if not unicodedata.combining(c)))
    has_lower = any(c.islower() for c in text)
    has_upper = any(c.isupper() for c in text)
    has_digit = any(c.isdigit() for c in text)
    has_symbol = any(not c.isalnum() and c not in _SEPARATORS for c in text)
    charset = (26 * has_lower) + (26 * has_upper) + (10 * has_digit) + (32 * has_symbol)
    per_char = math.log2(charset or 26)       # 0: letters of a script without upper and lower case
    low = text.lower()
    plain = low.translate(_LEET)
    # Next to a year, letters are taken for words whatever they look like: chance hardly ever puts one there. With
    # digits read as letters more is asked: they stand for the most common ones, so chance finds words more often.
    words = (_word_runs(low, low, 0.0 if _YEAR.search(low) else 0.7), _word_runs(plain, low, 0.85))
    cheapest = [0.0] + [math.inf] * len(low)            # to put together the first 0, 1, 2... characters
    for i, c in enumerate(low):
        alone = 0.0 if c in _SEPARATORS else min(per_char, math.log2(10)) if c.isdigit() else per_char
        for length, bits in [(1, alone), *(runs[i] for runs in words if i in runs), *_patterns_at(low, plain, i)]:
            cheapest[i + length] = min(cheapest[i + length], cheapest[i] + bits)
    bits, hint = cheapest[-1], ""
    if len(password) < MIN_PASSWORD_LEN:
        hint = f"Too short: use at least {MIN_PASSWORD_LEN} characters."
    elif bits < MIN_PASSWORD_BITS:
        hint = "Too predictable: generate one, or use six or more words chosen at random."
    return bits, not hint, hint


def password_strength(password: str):
    """(entropy_bits, acceptable). Same rule as the original script (16+ characters and 50+ bits),
    with a less gullible estimate: see password_feedback."""
    bits, ok, _hint = password_feedback(password)
    return bits, ok


# Lower-case letters and digits without the look-alikes (i l o 0 1): easy to read, type and dictate.
_PW_ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"
_PW_DRAWS = 1000        # after this many draws in a row that will not do, it gives up: more would not help


def generate_password(groups: int = 5, group_len: int = 5) -> str:
    """A random password such as 'k7fqm-2xwhp-9rtbn-c3hnv-u8dze' from the operating system's
    random generator: about 4.95 bits per character, 124 bits with the defaults."""
    if groups < 1 or group_len < 1:
        raise ValueError("groups and group_len must be at least 1")
    for _ in range(_PW_DRAWS):      # groups of one or two characters always read as small words: no draw would do
        pw = "-".join("".join(secrets.choice(_PW_ALPHABET) for _ in range(group_len)) for _ in range(groups))
        # A short one (three groups) can look like words by chance, less than once in a hundred: then another is drawn.
        if len(pw) < MIN_PASSWORD_LEN or password_feedback(pw)[1]:
            break
    return pw


# What make_password chooses from. The symbols are the ones of ASCII without those that give trouble: space, quotes, \
# and ` (forms and scripts change them), and ^ and ~ (on many keyboards they wait for the next letter).
_PW_SYMBOLS = "!#$%&()*+,-./:;<=>?@[]_{|}"
_PW_LOOKALIKES = "iIlL|1oO0"
MAX_PASSWORD_LEN = _PW_ANALYSED     # the longest make_password makes
NO_PASSWORD_KIND = "Choose at least one kind of character."


def _password_kinds(upper: bool, lower: bool, digits: bool, symbols: bool, no_lookalikes: bool) -> List[str]:
    """The characters of each kind that was chosen."""
    chosen = [chars for wanted, chars in ((upper, string.ascii_uppercase), (lower, string.ascii_lowercase),
                                          (digits, string.digits), (symbols, _PW_SYMBOLS)) if wanted]
    return ["".join(c for c in chars if not (no_lookalikes and c in _PW_LOOKALIKES)) for chars in chosen]


def password_choice_bits(length: int, upper: bool = True, lower: bool = True, digits: bool = True,
                         symbols: bool = True, no_lookalikes: bool = True) -> float:
    """What a password of make_password with these choices is worth, in bits: how many there are. 0 if no kind is chosen.
    That none of the kinds may be missing takes away less than one bit, which is not counted."""
    allowed = sum(map(len, _password_kinds(upper, lower, digits, symbols, no_lookalikes)))
    return length * math.log2(allowed) if allowed else 0.0


def shortest_password(upper: bool = True, lower: bool = True, digits: bool = True, symbols: bool = True,
                      no_lookalikes: bool = True) -> int:
    """The shortest length make_password accepts with these choices. ValueError if no kind is chosen."""
    each = password_choice_bits(1, upper, lower, digits, symbols, no_lookalikes)
    if not each:
        raise ValueError(NO_PASSWORD_KIND)
    return max(MIN_PASSWORD_LEN, math.ceil(MIN_PASSWORD_BITS / each))


def make_password(length: int, upper: bool = True, lower: bool = True, digits: bool = True, symbols: bool = True,
                  no_lookalikes: bool = True) -> str:
    """A random password with the kinds of characters that were chosen, and at least one of each.

    Every character is drawn among all the allowed ones, each as likely as any other. If a kind is missing, or
    password_feedback would refuse what came out, all of it is drawn again: putting in what lacks, or changing only a
    part, would make some passwords likelier than others. ValueError, with a text for the person, for choices that
    cannot give a good one.
    """
    least = shortest_password(upper, lower, digits, symbols, no_lookalikes)
    if not MIN_PASSWORD_LEN <= length <= MAX_PASSWORD_LEN:
        raise ValueError(f"Choose a length from {MIN_PASSWORD_LEN} to {MAX_PASSWORD_LEN} characters.")
    if length < least:
        raise ValueError(f"With so few different characters, {length} are too easy to guess. Use at least {least}, or "
                         "choose more kinds of characters.")
    kinds = _password_kinds(upper, lower, digits, symbols, no_lookalikes)
    allowed = "".join(kinds)
    for _ in range(_PW_DRAWS):
        pw = "".join(secrets.choice(allowed) for _ in range(length))
        if all(set(pw) & set(kind) for kind in kinds) and password_feedback(pw)[1]:
            return pw
    raise ValueError("No good password came out with these choices. Use a longer one, or choose more kinds of "
                     "characters.")


# -- Key derivation ------------------------------------------------------------

BAD_PASSWORD = "The password contains something that is not valid text. Type it again, or choose another one."


def _check_kdf_params(time_cost: int, memory_cost: int, parallelism: int):
    """Refuse key settings outside the ceilings. Called before every key derivation."""
    if not (1 <= time_cost <= KDF_MAX_TIME_COST):
        raise FormatError(f"This file asks for {time_cost} key-derivation passes; the most this app "
                          f"accepts is {KDF_MAX_TIME_COST}. It may be damaged or tampered with.")
    if not (8192 <= memory_cost <= KDF_MAX_MEMORY_COST):
        raise FormatError(f"This file asks for {memory_cost // 1024} MB of memory for key derivation; "
                          f"this app accepts {8192 // 1024} to {KDF_MAX_MEMORY_COST // 1024} MB. "
                          "It may be damaged or tampered with.")
    if not (1 <= parallelism <= KDF_MAX_PARALLELISM):
        raise FormatError(f"This file asks for {parallelism} key-derivation threads; the most this app "
                          f"accepts is {KDF_MAX_PARALLELISM}. It may be damaged or tampered with.")


def derive_key(password: str, salt: bytes, time_cost: int, memory_cost: int,
               parallelism: int, keyfile_key: Optional[bytes] = None) -> bytearray:
    _check_kdf_params(time_cost, memory_cost, parallelism)
    try:
        secret = password.encode("utf-8")
    except UnicodeEncodeError:
        secret = None                   # that error quotes the character and its position: it must not go any further
    if secret is None:
        raise ValueError(BAD_PASSWORD)
    try:
        raw = hash_secret_raw(
            secret=secret, salt=salt,
            time_cost=time_cost, memory_cost=memory_cost, parallelism=parallelism,
            hash_len=32, type=Type.ID,
        )
    except (MemoryError, HashingError):
        raise NotEnoughMemory(f"Not enough free memory: this key setting needs {memory_cost // 1024} MB.")
    return bytearray(raw) if keyfile_key is None else _mix_keyfile(raw, keyfile_key)


def _mix_keyfile(raw: bytes, keyfile_key: bytes) -> bytearray:
    """Second factor: without the key file the Argon2id output alone opens nothing."""
    return bytearray(hmac.new(bytes(keyfile_key), _KEYFILE_MIX_LABEL + bytes(raw), hashlib.sha256).digest())


def autotune_argon2(hooks: Hooks, target_ms: int = 300) -> dict:
    """Key settings that take about `target_ms` here: the "strong" profile, with more memory if there is time.

    Never less than that profile in passes or memory, which is what a guess costs; a remembered result
    below it (older versions wrote some) is measured again. Lanes only spread the same work over the cores.
    """
    best = dict(KDF_PROFILES["strong"])
    if AUTOTUNE_CACHE.exists():
        try:
            c = json.loads(AUTOTUNE_CACHE.read_text())
            if (best["time_cost"] <= int(c["time_cost"]) <= KDF_MAX_TIME_COST
                    and best["memory_cost"] <= int(c["memory_cost"]) <= KDF_MAX_MEMORY_COST
                    and 1 <= int(c["parallelism"]) <= KDF_MAX_PARALLELISM):
                hooks.log(f"Using cached key settings ({int(c['memory_cost']) // 1024} MB)")
                return {k: int(c[k]) for k in ("time_cost", "memory_cost", "parallelism")}
        except Exception:
            pass
    salt = os.urandom(16)
    memory_cost = best["memory_cost"]
    while True:
        hooks.check()
        t0 = time.monotonic()
        try:
            hash_secret_raw(secret=b"benchmark", salt=salt, time_cost=best["time_cost"],
                            memory_cost=memory_cost, parallelism=best["parallelism"],
                            hash_len=32, type=Type.ID)
        except (MemoryError, HashingError):
            return best                 # the last one that fitted; not remembered, memory may only be short now
        elapsed_ms = (time.monotonic() - t0) * 1000
        best["memory_cost"] = memory_cost
        if elapsed_ms >= target_ms or memory_cost >= KDF_MAX_MEMORY_COST:
            break
        memory_cost = min(memory_cost * 2, KDF_MAX_MEMORY_COST)
    hooks.log(f"Tuned key settings: {memory_cost // 1024} MB ({elapsed_ms:.0f} ms)")
    try:
        AUTOTUNE_CACHE.parent.mkdir(parents=True, exist_ok=True)
        AUTOTUNE_CACHE.write_text(json.dumps(best))
    except Exception:
        pass
    return best


# -- Key file (second factor) --------------------------------------------------

_KEYFILE_MIX_LABEL = b"ENCV-v8-keyfile\x01"
KEYFILE_EXTENSION = "encvkey"
KEYFILE_MAGIC = "ENCVKEY1"
KEYFILE_RANDOM_BYTES = 64
KEYFILE_MAX_SIZE = 64 << 20     # any file may serve as a key file, up to this size

_KEYFILE_HEADER_TEXT = (
    "# Cryptid key file. Keep it safe, and apart from your encrypted files.\n"
    "# Files protected with it can only be opened with this file AND the password.\n"
    "# If it is lost, that data is lost for good: keep a backup copy somewhere else.\n"
    "# You may copy it freely, but do not change the line below.\n")


def _parse_encvkey(data: bytes) -> Optional[bytes]:
    """The 64 random bytes of an Cryptid key file, or None if this is some other kind of file."""
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError:
        return None
    return _parse_keyfile_text(text)


def _parse_keyfile_text(text: str) -> Optional[bytes]:
    lines = [ln.strip() for ln in text.splitlines()]
    lines = [ln for ln in lines if ln and not ln.startswith("#")]
    if not lines or lines[0] != KEYFILE_MAGIC:
        return None
    try:
        raw = bytes.fromhex("".join(lines[1:]))
    except ValueError:
        raw = b""
    if len(raw) != KEYFILE_RANDOM_BYTES:
        raise FormatError("This key file is damaged or incomplete. Use the original or a backup copy.")
    return raw


def _decode_keyfile(data: bytes) -> str:
    """The text of a key file as an editor may have saved it: with a mark at the start, in UTF-16, or with a comment
    that is not ASCII. For any other kind of file it is nonsense, but never an error."""
    for mark, encoding in ((codecs.BOM_UTF8, "utf-8"), (codecs.BOM_UTF16_LE, "utf-16-le"),
                           (codecs.BOM_UTF16_BE, "utf-16-be")):
        if data.startswith(mark):
            return data[len(mark):].decode(encoding, "replace")
    if 0 in data[:2]:                   # UTF-16 without its mark: every other byte is zero
        return data.decode("utf-16-be" if data[0] == 0 else "utf-16-le", "replace")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("cp1252", "replace")


def _starts_as_keyfile(head: bytes) -> bool:
    lines = (ln.strip() for ln in _decode_keyfile(head).splitlines())
    return next((ln for ln in lines if ln and not ln.startswith("#")), "").startswith(KEYFILE_MAGIC)


def _is_keyfile(path: str) -> bool:
    """A Cryptid key file, also a damaged one: what counts is how it starts, after the comments."""
    with open(path, "rb") as f:
        return _starts_as_keyfile(f.read(1 << 16))


@dataclass
class _KeyFile:
    """What a key file stands for (digests of 32 bytes)."""
    digest: Optional[bytearray]             # None: a Cryptid key file, but its key cannot be read
    # Only for a Cryptid key file that an editor saved in another encoding. Earlier versions did not recognise it and
    # took it for any other file, in which every byte counts: somebody may have encrypted with it like that.
    as_it_is: Optional[bytearray] = None

    def clear(self):
        _zero(self.digest)
        _zero(self.as_it_is)


def load_keyfile(path: str) -> bytearray:
    """Digest (32 bytes) that stands for a key file.

    Cryptid key files are read in a form that survives copying through e-mail or editors
    (line endings, comments, spaces, encoding). Any other file also works, as in KeePass, but then
    every single byte counts: re-saving a photo or document changes the key.
    """
    kf = _read_keyfile(path)
    _zero(kf.as_it_is)
    if kf.digest is None:
        raise FormatError(KEYFILE_ALTERED)
    return kf.digest


KEYFILE_ALTERED = ("This is a Cryptid key file that some other program changed, and its key can no longer be read. Use "
                   "the original or a backup copy.")


def _read_keyfile(path: str) -> _KeyFile:
    shown = quoted(os.path.basename(path) or path)
    try:
        st = os.stat(path)
    except OSError:
        raise FormatError(f"The key file {shown} cannot be found. Is the USB stick or folder connected?")
    if not stat.S_ISREG(st.st_mode):
        raise FormatError(f"{shown} is not a file.")
    if st.st_size == 0:
        raise FormatError(f"The key file {shown} is empty.")
    if st.st_size > KEYFILE_MAX_SIZE:
        raise FormatError(f"{shown} is too big to be a key file (limit {KEYFILE_MAX_SIZE >> 20} MB).")
    try:
        with open(path, "rb") as f:
            data = f.read(KEYFILE_MAX_SIZE + 1)
    except OSError as e:
        raise FormatError(f"The key file {shown} cannot be read: {e.strerror or e}")

    def stands_for(key: bytes) -> bytearray:
        return bytearray(hashlib.sha256(b"ENCV-keyfile-v1" + key).digest())
    parsed = _parse_encvkey(data)
    if parsed is not None:
        return _KeyFile(stands_for(parsed))
    as_it_is = bytearray(hashlib.sha256(b"ENCV-rawfile-v1" + data).digest())
    if not _starts_as_keyfile(data[:1 << 16]):
        return _KeyFile(as_it_is)
    try:
        parsed = _parse_keyfile_text(_decode_keyfile(data))
    except FormatError:
        parsed = None
    return _KeyFile(None if parsed is None else stands_for(parsed), as_it_is)


def keyfile_id(digest: bytes) -> str:
    """Short fingerprint to tell key files apart (shown to the user, reveals nothing useful)."""
    h = hashlib.sha256(b"ENCV-keyid\x01" + bytes(digest)).hexdigest()[:8].upper()
    return f"{h[:4]}-{h[4:]}"


def _write_checked(path: str, data: bytes, check: Callable[[], None]):
    """Write a small new file, with the permissions of _create_exclusive from the first moment, and read it back.
    Never over anything. If something fails, `check` included, nothing is left of it."""
    fd = _create_exclusive(path)
    made = os.fstat(fd)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        with open(path, "rb") as f:
            if not hmac.compare_digest(f.read(len(data) + 1), data):
                raise OSError("What was written is not what was read back.")
        check()
    except BaseException:
        try:
            if os.path.samestat(os.lstat(path), made):      # only the one made here, not one put in its place
                os.remove(path)
        except OSError:
            pass
        raise
    _fsync_dir(os.path.dirname(path))


def copy_keyfile(path: str, dest: str, key_id: str = "") -> str:
    """Copy a key file and return its ID. Never overwrites anything, and leaves nothing if it fails.

    `key_id`: the ID it must have. Without it, the one it has now. Any file that serves as a key file can be copied.
    """
    dest = os.path.abspath(dest)
    key_id = key_id or keyfile_id(load_keyfile(path))
    with open(path, "rb") as f:
        data = f.read(KEYFILE_MAX_SIZE + 1)

    def check():
        if keyfile_id(load_keyfile(dest)) != key_id:        # something changed it since that ID was read
            raise OSError("This is not the expected key file: its key ID is another one.")
    try:
        _write_checked(dest, data, check)
    except FileExistsError:
        raise FileExistsError(f"{quoted(os.path.basename(dest))} already exists. A key file never replaces anything.")
    return key_id


def create_keyfile(path: str, extra_entropy: bytes = b"") -> str:
    """Write a new random key file and return its ID. Never overwrites anything.

    The 64 key bytes always come from the operating system's random generator. Whatever the user
    adds (mouse movements, typing) is mixed in on top, as in KeePass; it can only add to the
    randomness, never replace it, so a poor or predictable input cannot make the key weaker.
    """
    path = os.path.abspath(path)
    directory = os.path.dirname(path)
    if not os.path.isdir(directory):
        raise FileNotFoundError(f"The folder {quoted(directory)} does not exist.")
    pool = hashlib.sha512(b"ENCV-user-entropy\x01" + bytes(extra_entropy)).digest()
    raw = hmac.new(os.urandom(64), pool + struct.pack(">Q", time.time_ns()) + secrets.token_bytes(32),
                   hashlib.sha512).digest()
    assert len(raw) == KEYFILE_RANDOM_BYTES
    body = _KEYFILE_HEADER_TEXT + KEYFILE_MAGIC + "\n" + "\n".join(
        raw[i:i + 16].hex() for i in range(0, len(raw), 16)) + "\n"
    expected = hashlib.sha256(b"ENCV-keyfile-v1" + raw).digest()

    def check():                                # what is on disk must be what we mean
        if not hmac.compare_digest(bytes(load_keyfile(path)), expected):
            raise OSError("The key file could not be read back correctly.")
    try:
        _write_checked(path, body.encode("ascii"), check)
    except FileExistsError:
        raise FileExistsError(f"{quoted(os.path.basename(path))} already exists. A key file is never overwritten.")
    return keyfile_id(expected)


def file_needs_keyfile(path: str) -> bool:
    """True if this .enc file was protected with a key file (reads only the first 8 bytes)."""
    try:
        with open(path, "rb") as f:
            head = f.read(8)
    except OSError:
        return False
    return len(head) == 8 and head[:4] == FORMAT_MAGIC and head[5] == KDF_ARGON2ID_KEYFILE


def _zero(buf):
    if isinstance(buf, bytearray):
        for i in range(len(buf)):
            buf[i] = 0


def _need_keyfile_name(path: Optional[str]):
    """None means without a key file. An empty text is a mistake, such as a variable nobody filled in: taking it for
    None would encrypt without the key file, and say nothing."""
    if path is not None and not str(path).strip():
        raise ValueError("The name of the key file is empty. Choose the key file, or none at all.")


def _keyfile_for(header: dict, keyfile_path: Optional[str], res: "Result") -> Optional[_KeyFile]:
    """The key file to use for this .enc file (None if it needs none). Runs before any key derivation."""
    if header["keyfile"]:
        if not keyfile_path:
            raise FormatError("This file is protected with a key file as well as a password. "
                              "Choose the key file that was used to encrypt it.")
        return _read_keyfile(keyfile_path)
    if keyfile_path:
        res.warn("A key file was chosen, but this file is protected by a password only, "
                 "so the key file was not used.", "key file unused")
    return None


# -- Nonce / AAD / header ------------------------------------------------------

def _chunk_nonce(prefix: bytes, counter: int) -> bytes:
    return prefix + struct.pack(">Q", counter)


def _aad_base(header: bytes) -> bytes:
    return hashlib.sha256(header).digest()


def _chunk_aad(base: bytes, counter: int) -> bytes:
    return base + struct.pack(">Q", counter)


def _build_header(codec, chunk_size, salt, nonce_prefix, orig_size,
                  time_cost, memory_cost, parallelism, kdf_id=KDF_ARGON2ID) -> bytes:
    hdr = (FORMAT_MAGIC + struct.pack("<BBBB", FORMAT_VERSION, kdf_id, CIPHER_AES_GCM, codec)
           + struct.pack("<IIII", chunk_size, time_cost, memory_cost, parallelism)
           + salt + nonce_prefix + struct.pack("<Q", orig_size))
    assert len(hdr) == HEADER_SIZE
    return hdr


def _parse_header(raw: bytes) -> dict:
    if len(raw) < HEADER_SIZE:
        raise FormatError("File too small - damaged or not made by this app.")
    magic = raw[0:4]
    version, kdf_id, cipher_id, codec = struct.unpack("<BBBB", raw[4:8])
    chunk_size, time_cost, memory_cost, parallelism = struct.unpack("<IIII", raw[8:24])
    salt, nonce_prefix = raw[24:40], raw[40:44]
    orig_size = struct.unpack("<Q", raw[44:52])[0]

    if magic != FORMAT_MAGIC:
        raise FormatError("Not an encrypted file from this app (missing ENCV marker).")
    if version != FORMAT_VERSION:
        raise FormatError(f"Unsupported format version {version}.")
    if kdf_id not in (KDF_ARGON2ID, KDF_ARGON2ID_KEYFILE) or cipher_id != CIPHER_AES_GCM:
        raise FormatError("Unknown key-derivation or cipher id.")
    if codec not in COMPRESS_NAMES:
        raise FormatError(f"Unknown compression codec {codec}.")
    if not (16 * 1024 <= chunk_size <= 16 * 1024 * 1024):
        raise FormatError(f"Suspicious chunk size {chunk_size}.")
    _check_kdf_params(time_cost, memory_cost, parallelism)   # before any key derivation
    if orig_size > MAX_ORIG_SIZE:
        raise FormatError(f"Suspicious original size {orig_size}.")
    return {"codec": codec, "keyfile": kdf_id == KDF_ARGON2ID_KEYFILE, "chunk_size": chunk_size,
            "time_cost": time_cost,
            "memory_cost": memory_cost, "parallelism": parallelism,
            "salt": salt, "nonce_prefix": nonce_prefix, "orig_size": orig_size}


# -- Limits for what an archive may do while it is read -------------------------

@dataclass
class Limits:
    """Upper bounds applied while decoding and restoring. The defaults are far above
    anything a real backup reaches; they exist so that a damaged or hostile file
    stops with a clear message instead of filling the disk or the memory."""
    max_total_bytes: int = MAX_ORIG_SIZE    # decoded stream, 1 TiB (same ceiling as the header check)
    max_file_bytes: int = MAX_ORIG_SIZE     # one file inside an archive
    max_entries: int = 4_000_000            # files + folders in one archive, with those only named in a path
    max_path_len: int = 4096                # characters in an archive path
    max_component_len: int = 255            # one name inside that path, in bytes
    max_depth: int = 128                    # folders deep
    max_header_bytes: int = 1 << 20         # one PAX / GNU long-name record (read into RAM)
    max_global_headers: int = 16            # PAX records for the whole archive, which stay in RAM until its end
    max_global_bytes: int = 64 << 10        # and all of them together
    lzma_memlimit: int = 256 << 20          # decoder RAM; real files need about 9 MiB
    zstd_window: int = 1 << 27              # decoder window, 128 MiB (zstd's own default cap)
    free_space_margin: int = 16 << 20       # keep this much free after restoring
    max_seconds: Optional[float] = None     # wall-clock cap; off by default (restores can be long)
    max_noted_bytes: int = 64 << 20         # RAM for what is noted down about folders until the end (see _Extractor)


# The most that may be listed in an archive this app writes, and the most earlier versions open. They did not count
# the folders that are only named in a path, so restoring accepts twice as much: what they wrote has to open.
MAX_LISTED = Limits.max_entries // 2

_STREAM_SLACK = 1 << 20                     # end-of-archive blocks and read-ahead
_READ_STEP = 1 << 20                        # how much is pulled through the decoder per read
_SALVAGE_STEP = 16 << 10                    # salvage reads in small steps: a read that hits the damage
                                            # returns nothing, so everything before it must be out already
_ENTRY_SLACK = 16 << 10                     # tar header + padding + PAX record per entry
_META_CHAIN = 8                             # header records before one entry; tar needs four at most
_SPACE_EVERY = 256                          # new files and folders between two looks at the free space
_LINK_TYPES = (tarfile.SYMTYPE, tarfile.LNKTYPE)
_META_TYPES = (tarfile.XHDTYPE, tarfile.XGLTYPE, tarfile.SOLARIS_XHDTYPE,
               tarfile.GNUTYPE_LONGNAME, tarfile.GNUTYPE_LONGLINK)


def _add_warning(res: Result, msg: str, cap: int = 12):
    n = len(res.warnings)
    if n < cap:
        res.warn(msg, "inside")
    elif n == cap:
        res.warn("More warnings were left out.", "more")


# -- Streaming helpers ---------------------------------------------------------

class _CountingReader:
    """Wraps a source: counts bytes, optionally hashes them, honours cancel, can cap the length."""

    def __init__(self, src, hooks: Hooks, on_bytes: Callable[[int], None],
                 limit: Optional[int] = None, digest=None):
        self._src, self._hooks, self._on_bytes = src, hooks, on_bytes
        self._limit, self._digest, self.count = limit, digest, 0

    def read(self, n=-1):
        self._hooks.check()
        if self._limit is not None:
            room = self._limit - self.count
            if room <= 0:
                return b""
            n = room if (n is None or n < 0) else min(n, room)
        data = self._src.read(n)
        self.count += len(data)
        if self._digest is not None:
            self._digest.update(data)
        self._on_bytes(self.count)
        return data


class _ChunkDecryptReader(io.RawIOBase):
    """Authenticates + decrypts one chunk at a time; stops at the verified terminal chunk."""

    def __init__(self, fin, aesgcm: AESGCM, aad_base: bytes, nonce_prefix: bytes,
                 chunk_size: int, hooks: Optional[Hooks] = None,
                 on_consumed: Optional[Callable[[int], None]] = None):
        self._fin, self._aesgcm, self._aad_base = fin, aesgcm, aad_base
        self._nonce_prefix, self._chunk_size = nonce_prefix, chunk_size
        self._hooks, self._on_consumed = hooks, on_consumed
        self._counter = 0
        self._consumed = 0
        self._buf = b""
        self.done = False

    @property
    def opened(self) -> bool:
        """Whether the first block authenticated, so the key is the right one."""
        return self._counter > 0 or self.done

    def readable(self):
        return True

    def readinto(self, b):
        while not self._buf and not self.done:
            self._buf = self._next_chunk()
        if not self._buf:
            return 0
        n = min(len(b), len(self._buf))
        b[:n] = self._buf[:n]
        self._buf = self._buf[n:]
        return n

    def finish(self):
        """Authenticate the terminal chunk.

        Called after the decoder reached its end, so it has to be the next one: with any other the file is refused
        right there. Reading on would give whoever made it as much work, and memory, as they like.
        """
        if not self._buf and not self.done:
            self._buf = self._next_chunk()
        if self._buf or not self.done:
            raise ValueError("Unexpected extra data after the end of the compressed stream.")

    def _read(self, n: int) -> bytes:
        try:
            return self._fin.read(n)
        except OSError as e:
            raise SourceReadError(f"The encrypted file could not be read at this point "
                                  f"({e.strerror or e}).") from e

    def _next_chunk(self) -> bytes:
        if self._hooks:
            self._hooks.check()
        raw_len = self._read(CHUNK_LEN_SIZE)
        if len(raw_len) < CHUNK_LEN_SIZE:
            raise ValueError("Unexpected end of file - the file is truncated.")
        chunk_len = struct.unpack("<I", raw_len)[0]
        if chunk_len < TAG_SIZE or chunk_len > self._chunk_size + TAG_SIZE:
            raise ValueError(f"Corrupt chunk length at chunk {self._counter}.")
        ct_and_tag = self._read(chunk_len)
        if len(ct_and_tag) < chunk_len:
            raise ValueError(f"Truncated chunk at chunk {self._counter}.")
        self._consumed += CHUNK_LEN_SIZE + chunk_len
        if self._on_consumed:
            self._on_consumed(self._consumed)

        if chunk_len == 8 + TAG_SIZE:  # possible terminal chunk
            try:
                plaintext = self._aesgcm.decrypt(
                    _chunk_nonce(self._nonce_prefix, TERMINAL_COUNTER), ct_and_tag,
                    _chunk_aad(self._aad_base, TERMINAL_COUNTER))
                if len(plaintext) == 8:
                    stored = struct.unpack("<Q", plaintext)[0]
                    if stored != self._counter:
                        raise ValueError(f"Chunk count mismatch ({stored} vs {self._counter}) - "
                                         "file truncated or spliced.")
                    if self._read(1):
                        raise ValueError("Unexpected data after the end of the file.")
                    self.done = True
                    return b""
            except InvalidTag:
                pass  # ordinary 8-byte data chunk

        plaintext = self._aesgcm.decrypt(
            _chunk_nonce(self._nonce_prefix, self._counter), ct_and_tag,
            _chunk_aad(self._aad_base, self._counter))
        self._counter += 1
        return plaintext


class _Guarded:
    """The decoded stream, with a hard cap on how much may come out of it.

    Also replays the bytes that were read to recognise a tar header, so nothing is lost
    (the original Decrypt.py dropped them), and applies cancel and the optional time limit.
    """

    def __init__(self, stream, hooks: Hooks, limit: int, deadline: Optional[float] = None):
        self._s, self._hooks, self.limit, self._deadline = stream, hooks, limit, deadline
        self.count = 0
        self._replay = b""

    def allow(self, n: int):
        self.limit += n

    def unread(self, data: bytes):
        self._replay = data + self._replay

    def read(self, n=-1):
        if n is None or n < 0:
            n = 1 << 20
        self._hooks.check()
        if self._deadline is not None and time.monotonic() > self._deadline:
            raise LimitExceeded("Decoding took longer than the time limit allows.")
        if self._replay:
            out, self._replay = self._replay[:n], self._replay[n:]
            return out
        data = self._s.read(n)
        self.count += len(data)
        if self.count > self.limit:
            raise LimitExceeded(
                "The data inside expands to more than the file's header says "
                f"({size_str(self.limit)} allowed). Stopped before it could fill the disk.")
        return data

    def close(self):
        pass


def _read_exact(stream, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = stream.read(n - len(buf))
        if not chunk:
            break
        buf += chunk
    return bytes(buf)


# -- Bounded decoders ----------------------------------------------------------

class _ZstdReader:
    def __init__(self, source, limits: Limits):
        if not ZSTD_AVAILABLE:
            raise RuntimeError("This file uses zstd but the 'zstandard' package is missing.")
        dctx = zstd.ZstdDecompressor(max_window_size=limits.zstd_window)
        self._r = dctx.stream_reader(source, closefd=False)

    def read(self, n=-1):
        try:
            return self._r.read(n)
        except zstd.ZstdError as e:
            raise ValueError(f"The compressed data is damaged or exceeds the decoder limits ({e}).")

    def close(self):
        try:
            self._r.close()
        except Exception:
            pass


class _LzmaReader:
    """Pull-based xz/lzma decoder: output per call is bounded, RAM is capped, truncation is an error."""

    def __init__(self, source, chunk_size: int, limits: Limits):
        self._src, self._chunk = source, chunk_size
        self._dec = lzma.LZMADecompressor(memlimit=limits.lzma_memlimit)

    def read(self, n=-1):
        if n is None or n < 0:
            n = 1 << 20
        out = b""
        try:
            while not out:
                if self._dec.eof:
                    if self._dec.unused_data:
                        raise ValueError("Unexpected data after the end of the compressed stream.")
                    return b""
                data = b""
                if self._dec.needs_input:
                    data = self._src.read(self._chunk)
                    if not data:
                        raise ValueError("The compressed data ends unexpectedly (truncated).")
                out = self._dec.decompress(data, max_length=n)
        except lzma.LZMAError as e:
            raise ValueError(f"The compressed data is damaged or needs too much memory ({e}).")
        return out

    def close(self):
        pass


class _LzmaCompressReader:
    def __init__(self, source, chunk_size: int):
        self._src, self._chunk = source, chunk_size
        self._c = lzma.LZMACompressor(preset=6)
        self._buf = b""
        self._done = False

    def read(self, n=-1):
        if n is None or n < 0:
            n = self._chunk
        while len(self._buf) < n and not self._done:
            chunk = self._src.read(self._chunk)
            if chunk:
                self._buf += self._c.compress(chunk)
            else:
                self._buf += self._c.flush()
                self._done = True
        out, self._buf = self._buf[:n], self._buf[n:]
        return out

    def close(self):
        pass


def _make_compress_stream(source, codec: int, chunk_size: int, level: int):
    if codec == COMPRESS_ZSTD:
        cctx = zstd.ZstdCompressor(level=level, threads=-1)  # multi-core, same format
        return cctx.stream_reader(source, closefd=False)
    if codec == COMPRESS_LZMA:
        return _LzmaCompressReader(source, chunk_size)
    return source


def _make_decompress_stream(source, codec: int, chunk_size: int, limits: Limits):
    if codec == COMPRESS_ZSTD:
        return _ZstdReader(source, limits)
    if codec == COMPRESS_LZMA:
        return _LzmaReader(source, chunk_size, limits)
    return source


def _pick_codec(mode: str, is_dir: bool, src: str) -> int:
    if mode == "none":
        return COMPRESS_NONE
    if mode == "lzma":
        return COMPRESS_LZMA
    if mode == "auto" and not is_dir and Path(src).suffix.lower() in INCOMPRESSIBLE_EXT:
        return COMPRESS_NONE
    return COMPRESS_ZSTD if ZSTD_AVAILABLE else COMPRESS_LZMA


# -- Safe files: temp files, publishing, opening sources -------------------------

_TEMP_PREFIX = ".encv-"         # what is not finished yet; see RunPaths.look_around


def _make_temp(directory: str):
    """Exclusive (O_EXCL), unpredictable name, never follows a planted link. Mode 0600: only its owner can read it,
    except on Windows, where a file takes the permissions of its folder."""
    fd, path = tempfile.mkstemp(prefix=_TEMP_PREFIX, suffix=".tmp", dir=directory)
    return fd, path


def _make_temp_dir(directory: str) -> str:
    # Mode 0700, which on Windows only counts with recent versions of Python. The name is kept short: while restoring,
    # every path inside is this much longer.
    return tempfile.mkdtemp(prefix=_TEMP_PREFIX, dir=directory)


def _fsync_dir(directory: str):
    try:
        dir_fd = os.open(directory, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except (OSError, AttributeError):
        pass  # Windows cannot open directories this way


def _create_exclusive(path: str, mode: int = 0o600) -> int:
    """A new file, never one that is there. With this mode only its owner can read it, but not on Windows: there the
    mode counts for nothing, and a file takes the permissions of its folder."""
    flags = (os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
             | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0))
    return os.open(path, flags, mode)


def _open_regular(path: str):
    """Open a file for reading without following a link, and only if it is a regular file."""
    flags = (os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
             | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0))
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, "not a regular file any more", path)
    except BaseException:
        os.close(fd)
        raise
    return os.fdopen(fd, "rb"), st


def _zone_stream(path: str) -> str:
    r"""Where Windows keeps the mark of a file. With \\?\ in front, because this name is longer than the one of the file:
    near the limit of 260 characters the file could be opened, and its mark would seem not to be there."""
    full = os.path.abspath(path)
    return ("" if full.startswith("\\\\") else "\\\\?\\") + full + ":Zone.Identifier"


def _download_zone(path: str) -> int:
    """3 or 4 if Windows has the file marked as coming from the Internet or from a site that is not trusted; else 0.
    Because of that mark Windows and Office are careful with it, so what comes out of it has to get one too."""
    if os.name != "nt":
        return 0
    try:
        with open(_zone_stream(path), "rb") as f:
            text = f.read(1 << 16).decode("latin-1")
    except (OSError, ValueError):
        return 0                        # no mark, or a drive that cannot keep any
    found = re.search(r"^[ \t]*ZoneId[ \t]*=[ \t]*([0-9]+)[ \t]*\r?$", text, re.IGNORECASE | re.MULTILINE)
    return int(found[1]) if found and found[1] in ("3", "4") else 0


def _mark_download(path: str, zone: int) -> bool:
    """Only the zone goes in: the mark of the encrypted file can hold the address it came from. It changes the date
    of the file, so it goes before setting that. False if it could not be written (a FAT drive)."""
    try:
        with open(_zone_stream(path), "wb") as f:
            f.write(b"[ZoneTransfer]\r\nZoneId=%d\r\n" % zone)
        return True
    except (OSError, ValueError):
        return False


def _link_noclobber(src: str, dst: str) -> bool:
    """Give `src` the extra name `dst`, failing with FileExistsError if anything is there.

    Returns True if `src` was renamed instead (file systems without hard links), in which
    case the old name is already gone.
    """
    try:
        os.link(src, dst)
        return False
    except FileExistsError:
        raise
    except OSError:
        pass  # FAT/exFAT, some network shares: no hard links
    if os.name == "nt":
        os.rename(src, dst)             # it refuses to replace
        return True
    # Elsewhere a rename replaces whatever is there. So the name is taken first with an empty file, which fails if
    # there is anything, and the rename replaces that one. What remains: another program that opens the empty file
    # and writes in it between the check and the rename, which are two calls in a row.
    with os.fdopen(_create_exclusive(dst), "wb") as f:
        mine = os.fstat(f.fileno())

        def still_mine() -> bool:
            now = os.lstat(dst)
            return os.path.samestat(now, mine) and now.st_size == 0
        try:
            if not still_mine():
                raise FileExistsError(errno.EEXIST, "something appeared there", dst)
            os.rename(src, dst)
        except BaseException:
            try:
                if still_mine():
                    os.unlink(dst)
            except OSError:
                pass
            raise
    return True


def _drop_name(extra: str, final: str, res: Result):
    """Remove the name a finished file had before `final`. If that fails the file has two names, and is as good."""
    try:
        os.unlink(extra)
    except FileNotFoundError:
        pass
    except OSError as e:
        res.warn(f"A second name of the finished file could not be removed ({_why(e)}): {quoted(extra)}. You can delete "
                 f"it: the file itself is {quoted(final)}", "leftover")


def _path_keys(path: str) -> set:
    """What identifies the item `path` leads to. Two paths that share a key are the same item, whether
    they are relative or absolute, use "..", other capitals on Windows, a link or a second name."""
    full = os.path.abspath(path)
    keys = {os.path.normcase(full)}
    for p in {path, full}:                  # they can differ: "link/.." is not the folder the link is in
        keys.add(os.path.normcase(os.path.realpath(p)))
        try:
            st = os.stat(p)
        except (OSError, ValueError):
            continue                        # gone or unreadable: its path is all there is to compare
        if st.st_ino:                       # some network drives give no number
            keys.add((st.st_dev, st.st_ino))
    return keys


def _lineage(path: str):
    """`path` and every folder above it."""
    while True:
        yield path
        parent = os.path.dirname(path)
        if parent == path:
            return
        path = parent


def _is_inside(child: str, parent: str) -> bool:
    """True if `child` is `parent` or anything below it, however the two are written."""
    top = _path_keys(parent)
    return any(not top.isdisjoint(_path_keys(p)) for p in _lineage(os.path.realpath(child)))


# How each service calls the folder it keeps synchronised. Capitals count: "dropbox" can be a folder with code.
_CLOUD_ANYWHERE = {"Dropbox": r"Dropbox( \(.+\))?", "Google Drive": r"Google ?Drive( \(.+\))?",
                   "iCloud Drive": r"iCloud ?Drive|iCloud Photos", "Nextcloud": r"Nextcloud\d*",
                   "ownCloud": r"ownCloud\d*", "Box": r"Box Sync", "pCloud": r"pCloud ?Drive", "MEGA": r"MEGAsync"}
_MY_DRIVE = r"My Drive|Mi unidad|Mon Drive|Meine Ablage|Il mio Drive|Meu Drive"
# These can be the name of any other folder, so they only count where the service puts them: right in the folder of
# the person, or at the root of the drive it adds.
_CLOUD_AT_HOME = {"OneDrive": r"OneDrive( - .+)?", "Dropbox": r".+ Dropbox", "Google Drive": _MY_DRIVE, "MEGA": r"MEGA"}
_CLOUD_AT_ROOT = {"Google Drive": _MY_DRIVE + r"|Shared drives|Unidades compartidas"}
if os.name == "nt":
    _CLOUD_AT_HOME["Box"] = r"Box"      # there is no Box program for Linux


def cloud_service(path: str) -> str:
    """The name of the service that seems to synchronise the folder `path` with the cloud, or "". Whatever is saved
    there is uploaded, so nothing readable should be.

    Only the names in the path and the environment variables of OneDrive are looked at, so it is a guess. It does not
    see a folder with a name of its own, nor pCloud on Windows, which is a drive with nothing but a letter.
    """
    for name in ("OneDrive", "OneDriveConsumer", "OneDriveCommercial"):
        root = os.environ.get(name)
        if root and os.path.dirname(root) != root and _is_inside(path, root):
            return "OneDrive"
    home = os.path.expanduser("~")
    homes = {os.path.normcase(os.path.abspath(home)), os.path.normcase(os.path.realpath(home))}
    for full in dict.fromkeys((os.path.abspath(path), os.path.realpath(path))):     # a link can lead to one of them
        for folder in _lineage(full):
            parent, name = os.path.split(folder)
            kinds = [_CLOUD_ANYWHERE]
            if os.path.normcase(parent) in homes:
                kinds.append(_CLOUD_AT_HOME)
            if os.path.dirname(parent) == parent:
                kinds.append(_CLOUD_AT_ROOT)
            for kind in kinds:
                for service, pattern in kind.items():
                    if re.fullmatch(pattern, name):
                        return service
    return ""


def _folder_id(path: str) -> Optional[tuple]:
    """What tells a folder from another one that takes its name: its real path, its disk and its number there.
    None if there is no folder."""
    try:
        st = os.stat(path)
        return (os.path.normcase(os.path.realpath(path)), st.st_dev, st.st_ino) if stat.S_ISDIR(st.st_mode) else None
    except (OSError, ValueError):
        return None


def _birth(where, st: os.stat_result) -> Optional[int]:
    """When the disk made an item, in nanoseconds, or None if it does not say. `where` is its path or the number of an
    open file, and `st` what os.stat said of it."""
    if os.name == "nt":
        return getattr(st, "st_birthtime_ns", st.st_ctime_ns)       # before Python 3.12 it was only called ctime
    # Linux knows it too, but os.stat does not ask for it: statx does, a function of the C library since 2018.
    try:
        import ctypes
        statx = ctypes.CDLL(None).statx
        at_cwd, at_open_file, birth, answer = -100, 0x1000, 0x800, ctypes.create_string_buffer(256)
        asked = (where, b"", at_open_file) if isinstance(where, int) else (at_cwd, os.fsencode(where), 0)
        if statx(*asked, birth, answer) != 0 or not struct.unpack_from("=I", answer, 0)[0] & birth:
            return None
        seconds, nanoseconds = struct.unpack_from("=qI", answer, 80)
        return seconds * 10 ** 9 + nanoseconds
    except (ImportError, OSError, AttributeError, ValueError):
        return None


def _item_id(where) -> Optional[tuple]:
    """What tells an item from any other that takes its path later: its disk, its number there and when it was made
    (see _birth). None if there is nothing, or the disk gives no numbers. `where` is a path or an open file's number."""
    try:
        st = os.stat(where)
    except (OSError, ValueError):
        return None
    return (st.st_dev, st.st_ino, _birth(where, st)) if st.st_ino else None


def _why_another_item(before: Optional[tuple], now: Optional[tuple]) -> str:
    """Why an earlier result has to stay although it was made from the same path, or "" if the item there is still the
    same one. Both are an _item_id. The number decides: on Windows a new file can inherit the date of the one that had
    its name a moment ago. The date is for the disks that give the number of a file that is gone to a new one."""
    if before is None or now is None or before[:2] == now[:2] and None in (before[2], now[2]):
        return ("it could not be confirmed that the item it was made from is still the one that is there, so it may be "
                "the only copy of it")
    if before != now:
        return "another item has taken the place of the one it was made from, so it may be the only copy of that one"
    return ""


_LOOK_SECONDS = 1.0             # the most look_around may take: the job matters more


class WrongFolder(OSError):
    """The folder to save to is no longer there, or another one has taken its place."""


class RunPaths:
    """What one run must never overwrite, and the folder it saves to.

    The command line and the window make one for each run and hand it to every job. Without it "overwrite"
    could replace the result of one item with the next one's (A/report.txt and B/report.txt into one folder)
    when the first original is already gone, or replace a file that is still waiting for its turn.

    `paths`: everything the run reads, and anything else it must leave alone, whatever happens: also an earlier
    result that may be the only copy of something, because its original was removed. The jobs add their own
    results as they write them.
    `results`: earlier results whose original is still there, as (result, source it was made from, Result.source_id).
    Only the job that encrypts that same source may replace one, and only if the item there is still the one of
    source_id: somebody can have removed it and saved another with its name. If that value is None, nobody can tell,
    and the result stays. Without it, as a pair, only the path is compared. If a result is there twice, the last one
    counts.
    `folder`: the chosen folder to save to, see use_folder.
    """

    def __init__(self, paths=(), results=(), folder: Optional[str] = None):
        self._new = [(p, "") for p in paths]        # looked up on the disk only once there is something to compare
        self._new_results = list(results)
        self._why: dict = {}            # what identifies each path (_path_keys) -> why it is left alone
        self._made_from: dict = {}      # the same for each earlier result -> its source, and its source_id if given
        self._folders: set = set()
        self._places: dict = {}         # folder to save to -> its _folder_id when this run began to use it
        self.created = ""               # the folder a job of this run had to create, for whoever tells the person
        self._made: list = []           # that one and the ones above it that did not exist: (path, _folder_id)
        self._looked: set = set()       # folders where look_around has been
        self._notes: List[Note] = []    # what it found, see take_notes
        if folder is not None:
            self.use_folder(folder)

    def add(self, path: str, why: str = ""):
        """Leave `path` alone too. `why` completes the sentence "'name' was not replaced: ..."."""
        self._new.append((path, why))

    def why_spared(self, path: str, source: str, encrypting: bool = True) -> str:
        """Why the job that works on `source` must not replace `path`, or "" if this run has nothing against it.

        It is spared too inside a folder that has to be left alone, except the one being encrypted right now:
        what that one holds is already in the new file."""
        while self._new:
            p, why = self._new.pop(0)
            keys = _path_keys(p)
            self._why.update((k, why or "this run needs it, or was told to leave it alone") for k in keys
                             if why or k not in self._why)
            if os.path.isdir(p):
                self._folders |= keys
        while self._new_results:
            result, *made_from = self._new_results.pop(0)
            self._made_from.update(dict.fromkeys(_path_keys(result), made_from))
        keys, own = _path_keys(path), _path_keys(source)
        for k in keys & self._why.keys():
            return self._why[k]
        for k in keys & self._made_from.keys():
            if not encrypting:
                return "it is an earlier result"
            made_from, *known = self._made_from[k]
            if own.isdisjoint(_path_keys(made_from)):
                return "it is an earlier result, made from another item"
            why = _why_another_item(known[0], _item_id(source)) if known else ""
            if why:
                return why
        folders = self._folders - own
        if folders and any(not folders.isdisjoint(_path_keys(p))
                           for p in _lineage(os.path.realpath(os.path.dirname(path)))):
            return "it is inside a folder that this run needs, or was told to leave alone"
        return ""

    # -- the folder to save to
    @staticmethod
    def _place(path: str) -> str:
        return os.path.normcase(os.path.abspath(path))

    def use_folder(self, path: str, renew: bool = False):
        """Remember which folder this is, if there is one. From then on it is neither created again if it goes away
        (an unplugged drive) nor changed for another one that takes its place. Each job does this when it starts;
        call it before if time may pass, for example when the person presses the button."""
        now = _folder_id(path)
        if now is not None and (renew or self._place(path) not in self._places):
            self._places[self._place(path)] = now

    def check_folder(self, path: str):
        """Raises WrongFolder if it is no longer the folder that use_folder saw."""
        known = self._places.get(self._place(path))
        if known is None or _folder_id(path) == known:
            return
        if not os.path.isdir(path):
            raise WrongFolder(f"The folder to save to is no longer there: {quoted(path)}. Connect its drive, or choose "
                              "another one, and try again.")
        raise WrongFolder("Another folder has taken the place of the one to save to (another disk, or a link): "
                          f"{quoted(path)}. Check it and try again.")

    def make_folder(self, path: str):
        """The jobs call it before they write anything: checks the folder or, if this run never saw one there, creates
        it, with the ones above it that are missing, and says so in `created`."""
        self.check_folder(path)
        if self._place(path) in self._places:
            return
        missing = list(itertools.takewhile(lambda p: not os.path.isdir(p), _lineage(path)))
        try:
            for folder in reversed(missing):
                try:
                    os.mkdir(folder)
                except FileExistsError:
                    if not os.path.isdir(folder):
                        raise
                else:
                    self._made.append((folder, _folder_id(folder)))
                    self.created = folder
        except OSError:
            self.drop_folder()
            raise
        self.use_folder(path)

    def look_around(self, path: str):
        """The jobs call it before they write in a folder, and it looks there once: a power cut, or a process that was
        killed, leaves what was not finished, and if it was decrypting that can be read by anybody.

        It only tells: it may as well belong to another Cryptid that is working there now. Neither a folder that
        cannot be listed nor one with a great many files may stop the job, or keep it waiting."""
        place = self._place(path)
        if place in self._looked:
            return
        self._looked.add(place)
        found, first, until = 0, [], time.monotonic() + _LOOK_SECONDS
        try:
            with os.scandir(path) as items:
                for item in items:
                    if item.name.startswith(_TEMP_PREFIX):
                        found += 1
                        if len(first) < 3:
                            first.append(quoted(item.path))
                    if time.monotonic() > until:
                        break
        except OSError:
            pass
        if found:
            what = ("An unfinished item from a Cryptid that was cut short is" if found == 1 else
                    f"{found} unfinished items from a Cryptid that was cut short are")
            self._notes.append(Note(
                f"{what} in the folder to save to, and may hold readable data: {', '.join(first)}"
                f"{f' and {found - len(first)} more' if found > len(first) else ''}. If no other Cryptid is working "
                "there now, you can delete what starts with .encv- in that folder.", "cut short"))

    def take_notes(self) -> List[Note]:
        """What look_around found and nobody has told yet. A job that ends well puts it in its warnings; if they all
        failed, it is for the caller to tell."""
        notes, self._notes = self._notes, []
        return notes

    def drop_folder(self):
        """For the caller, if the job that created `created` failed: remove the folders this run created, from the
        inside out, as long as each is still that folder and there is nothing in it. Then the next job may create them.
        If one has to stay, `created` says which."""
        while self._made:
            folder, known = self._made[-1]
            if known is None or _folder_id(folder) != known:
                break
            try:
                os.rmdir(folder)
            except OSError:
                break
            self._made.pop()
            self._places.pop(self._place(folder), None)
        self.created = self._made[-1][0] if self._made else ""


def _numbered(name: str, i: int, is_dir: bool = False) -> str:
    """"name (i)", short enough for the file system."""
    root, ext = (name, "") if is_dir else os.path.splitext(name)
    if _name_units(ext, _WINDOWS) > 64:             # no real extension, just a long name with a dot
        root, ext = name, ""
    return _fit_name(root, f" ({i}){ext}")


def _names(name: str, is_dir: bool = False):
    """`name`, then "name (1)", "name (2)"..."""
    yield name
    for i in itertools.count(1):
        yield _numbered(name, i, is_dir)


def _free_path(path: str, is_dir: bool = False) -> str:
    """`path`, or the first numbered variant of it where there is nothing yet."""
    directory, name = os.path.split(path)
    return next(p for p in (os.path.join(directory, n) for n in _names(name, is_dir)) if not os.path.lexists(p))


def _may_be_encrypted(path: str) -> bool:
    try:
        return read_magic(path) == FORMAT_MAGIC
    except OSError:
        return True                     # cannot be told: treat it as one


_JUST_WRITTEN = "this run has just written it"


def _why_not_replaced(path: str, st: os.stat_result, source: str, run: RunPaths, removing: bool,
                      restoring: bool) -> str:
    """Why the file that is already there has to stay, or "" if it may go to the bin. See _publish_file."""
    if is_link(path, st):
        return "it is a link"
    if stat.S_ISDIR(st.st_mode):
        return "it is a folder, and only files are replaced"
    if not stat.S_ISREG(st.st_mode):
        return "it is not a regular file"
    why = run.why_spared(path, source, encrypting=not restoring)
    if why:
        return why
    try:
        if _is_keyfile(path):
            return "it is a key file, and what it protects cannot be opened without it"
    except OSError as e:
        return f"it could not be read to see whether it is a key file ({_why(e)})"
    if (restoring or removing) and _may_be_encrypted(path):
        if restoring:       # its name was chosen by whoever made the file being decrypted, not by the person
            return "it is an encrypted file, and decrypting never replaces one: it may be the only copy of what it holds"
        return "it may be the only encrypted copy of something whose original was already removed"
    if not TRASH_AVAILABLE:
        return f"it cannot be moved to the {_TRASH_NAME} here ({_TRASH_NEEDS} is missing)"
    return ""


def _publish_file(tmp: str, directory: str, name: str, policy: str, source: str, run: RunPaths,
                  res: Result, removing: bool = False, restoring: bool = False) -> str:
    """Give a finished temp file its final name. Never replaces anything unless policy is 'overwrite', and then
    only a file that nobody needs, which goes to the bin. Otherwise it gets a free name, and a warning.

    `removing`: the original goes afterwards. Then an encrypted file is not replaced either: if an earlier
    run removed only part of a folder, that file is the only copy of that part and the new one lacks it.
    `restoring`: the new file comes from an encrypted one, so it is never the new version of an earlier result, and
    its name can come from there too: an encrypted file is not replaced then either.

    Once the file has a name that is not the temporary one, nothing here fails: there is a result to report.
    """
    final = os.path.join(directory, name)
    why, old = "something appeared there at the last moment", None
    if policy == "overwrite":
        try:
            old = os.lstat(final)
        except FileNotFoundError:
            pass
        else:
            why = _why_not_replaced(final, old, source, run, removing, restoring)
    replace = old is not None and not why
    for n in _names(name):
        if replace and n == name:
            continue                    # first a name of its own: there is never a moment with only one of the two
        cand = os.path.join(directory, n)
        try:
            moved = _link_noclobber(tmp, cand)
        except FileExistsError:
            if policy == "skip":
                raise Skipped(f"{quoted(_show(name))} already exists")
            continue
        break
    if not moved:
        _drop_name(tmp, cand, res)
    _fsync_dir(directory)
    run.add(cand, _JUST_WRITTEN)
    if replace:
        cand = _take_place(cand, final, old, run, res)
    elif policy == "overwrite" and n != name:
        res.warn(f"{quoted(_show(name))} was not replaced: {why}. Saved as {quoted(_show(n))} instead.", "not replaced")
    return cand


def _item_at(path: str) -> Optional[tuple]:
    """The _identity of what is there, or None if there is nothing."""
    try:
        return _identity(os.lstat(path))
    except (OSError, ValueError):
        return None


def _take_place(new: str, wanted: str, old: os.stat_result, run: RunPaths, res: Result) -> str:
    """Move the file called `wanted` to the bin and give its name to `new`, which is finished and has a name of its
    own. Returns the name `new` ends up with: if a step fails it keeps the one it has, and a warning says why."""
    place, why, was = None, "", _identity(old)
    if _item_at(wanted) == was:
        encrypted = _may_be_encrypted(wanted)       # before it goes: nobody may know where it is afterwards
        try:
            place = _send2trash(wanted)
        except (Exception, KeyboardInterrupt) as e:  # noqa: BLE001
            why = f"it could not be moved to the {_TRASH_NAME} ({_why(e)})"
        there = _item_at(wanted)
        # By its number if it has one: a bin that tried and gave up may have changed its dates.
        if there is not None and (there[3] == was[3] if was[3] else there[:2] == was[:2]):
            why = why or f"it could not be moved to the {_TRASH_NAME} (it is still in its place)"
        else:
            res.replaced, res.replaced_encrypted = wanted, encrypted
    else:
        why = "something changed it at the last moment"
    saved = f"The new file was saved as {quoted(_show(os.path.basename(new)))}."
    if not res.replaced:
        res.warn(f"{quoted(_show(os.path.basename(wanted)))} was not replaced: {why}. {saved}", "not replaced")
        return new
    old_file, old_one, care = "file", "one", ""
    if res.replaced_encrypted:
        old_file = old_one = "encrypted file"
        care = f" It may be the only copy of what it holds: check that before you empty the {_TRASH_NAME}."
    if why or not (place is None or place and os.path.lexists(place)):      # None: this bin never says where
        res.replaced_unconfirmed = True
        res.warn(f"The {old_file} that was already there is no longer in its place, and it could not be confirmed that "
                 f"it is in the {_TRASH_NAME}: {quoted(wanted)}. Look for it there.{care} {saved}",
                 "replaced unconfirmed")
        return new
    try:
        moved = _link_noclobber(new, wanted)
    except OSError as e:
        why = "something else appeared there" if isinstance(e, FileExistsError) else _why(e)
        res.warn(f"The {old_file} that was already there is now in the {_TRASH_NAME}: {quoted(wanted)}.{care} The new "
                 f"one could not take its name ({why}). {saved}", "replaced")
        return new
    if not moved:
        _drop_name(new, wanted, res)
    _fsync_dir(os.path.dirname(wanted))
    run.add(wanted, _JUST_WRITTEN)
    res.warn(f"Replaced the file that was already there: {quoted(wanted)}. The old {old_one} is now in the "
             f"{_TRASH_NAME}.{care}", "replaced")
    return wanted


def _publish_dir(item: str, directory: str, name: str, policy: str, run: RunPaths, res: Result) -> str:
    """Move a restored folder to its final name. A folder never replaces anything, whatever the policy."""
    final = os.path.join(directory, name)
    if os.path.lexists(final):
        if policy == "skip":
            raise Skipped(f"{quoted(_show(name))} already exists")
        final = _free_path(final, is_dir=True)
        if policy == "overwrite":
            res.warn(f"{quoted(_show(name))} was not replaced: a folder never replaces what is already there. "
                     f"Saved as {quoted(_show(os.path.basename(final)))} instead.", "not replaced")
    os.rename(item, final)
    _fsync_dir(directory)
    run.add(final, _JUST_WRITTEN)
    return final


def _publish_tree(tmp_dir: str, out_dir: str, name: str, policy: str, source: str, run: RunPaths,
                  res: Result) -> str:
    """Move what came out of an archive to its place, and return that place.

    One item takes its own name, as the policy says. Several (Cryptid never writes such an archive) stay
    together in a new folder called `name`: loose, they could replace files that have nothing to do with it.
    """
    items = sorted(os.listdir(tmp_dir))
    if len(items) > 1:
        final = _publish_dir(tmp_dir, out_dir, name, "rename", run, res)
        res.warn(f"This file holds {len(items)} separate items. They were restored together in a "
                 f"new folder: {quoted(final)}", "items together")
        return final
    for entry in items:
        item = os.path.join(tmp_dir, entry)
        if os.path.isdir(item) and not is_link(item):
            return _publish_dir(item, out_dir, entry, policy, run, res)
        return _publish_file(item, out_dir, entry, policy, source, run, res, restoring=True)
    raise FormatError("What was inside this file was restored, but it was gone before it could get its name: another "
                      "program, such as an antivirus, may have removed it.")


def _nearest_folder(directory: str) -> str:
    """`directory` or, if it does not exist yet, the nearest one above it that does."""
    return next((p for p in _lineage(directory) if os.path.isdir(p)), directory)


def _check_free_space(directory: str, need: int, limits: Limits):
    try:
        free = shutil.disk_usage(_nearest_folder(directory)).free
    except OSError:
        return
    if need + limits.free_space_margin > free:
        raise LimitExceeded(f"Not enough free space in {quoted(directory)}: about {size_str(need)} needed, "
                            f"{size_str(free)} free. Nothing was written.")


def _is_too_long(e: OSError, path: str) -> bool:
    """Whether `e` means that `path`, or its last part, is too long. Windows says of a name with more than 255
    characters that it is not valid, as of one with a colon: there it has to be measured too."""
    return (e.errno == errno.ENAMETOOLONG or getattr(e, "winerror", None) == 206
            or os.name == "nt" and e.errno == errno.EINVAL and _name_units(os.path.basename(path), True) > 255)


def _check_name(directory: str, name: str, what: str, how: str):
    """Refuse a result whose name does not fit, before the work and not after it. `what` and `how` complete the message:
    which file it is, and how to shorten its name.

    The disk is asked, because each has its own limit. A folder that does not exist yet can only be asked about the
    name, not about the whole path: ask again once it is there.
    """
    path = os.path.join(_nearest_folder(directory), name)
    try:
        os.lstat(path)
        return
    except ValueError:
        return
    except OSError as e:
        # Windows without long paths: "the path cannot be found" (3), though the folder is there.
        if not (_is_too_long(e, path) or getattr(e, "winerror", None) == 3 and _name_units(path, True) >= 260):
            return
    raise LimitExceeded(f"The name of the {what} would be too long for this folder: {quoted(_show(name))}. {how}, or "
                        "choose a folder with a shorter path.")


def _translate_oserror(e: OSError, hooks: Hooks) -> Optional[Exception]:
    left = "Nothing was left behind." if not hooks.left else \
        f"Something unfinished could not be removed: {quoted(hooks.left[0])}"
    if e.errno in (errno.ENOSPC, getattr(errno, "EDQUOT", -1)):
        return LimitExceeded("The disk is full (or a quota was reached). Free some space or pick another "
                             f"destination and try again. {left}")
    if _is_too_long(e, str(e.filename2 or e.filename or "")):
        return LimitExceeded("A file name or path is too long for this location. Choose a folder with a "
                             f"shorter path (or a shorter name) and try again. {left}")
    return None


def _clean_up(tmp: str, directory: str, run: RunPaths, hooks: Hooks):
    """Remove something unfinished. If it stays, hooks.left says so: nobody may claim then that nothing was left."""
    if os.path.isdir(tmp):
        shutil.rmtree(tmp, ignore_errors=True)
        if not os.path.lexists(tmp):
            return
    else:
        try:
            os.remove(tmp)
            return
        except FileNotFoundError:
            try:
                run.check_folder(directory)
                return                  # somebody else removed it
            except WrongFolder:
                pass                    # it went away with the folder (its drive, or a new name) it is in
        except OSError:
            pass
    hooks.left.append(tmp)
    try:
        hooks.log(f"Something unfinished could not be removed: {quoted(tmp)}")
    except Exception:  # noqa: BLE001
        pass                            # the error that led here is the one to report


# -- Folder -> tar -------------------------------------------------------------

def _normalize_tarinfo(ti: tarfile.TarInfo) -> tarfile.TarInfo:
    ti.uid = ti.gid = 0
    ti.uname = ti.gname = ""
    return ti


def _identity(st: os.stat_result, strict: bool = True) -> tuple:
    """What tells a file from any other, and from itself once it was changed: its size and date and, with
    `strict`, also its ctime (which no program can set; Windows has none) and the number the disk knows it by.
    Those two are None where they are not known."""
    if not strict:
        return st.st_size, st.st_mtime_ns, None, None
    return (st.st_size, st.st_mtime_ns, None if os.name == "nt" else st.st_ctime_ns,
            (st.st_dev, st.st_ino) if st.st_ino else None)


def _scan_dir(target: str, skipped: List[str], snapshot: Optional[list] = None, strict: bool = True):
    """Sorted list of (full_path, arcname, size, kind, mtime_ns). Raises on unreadable folders.
    `snapshot` gets (full_path, kind, identity) of each one: what _source_unchanged and the removal compare with."""
    snapshot = [] if snapshot is None else snapshot
    def _raise(err):
        raise err

    top = os.path.basename(os.path.abspath(target)) or "folder"
    entries = []
    for root, dirs, files in os.walk(target, onerror=_raise):
        keep = []
        for d in sorted(dirs):
            if is_link(os.path.join(root, d)):       # os.walk would enter a junction
                skipped.append(os.path.join(root, d))
            else:
                keep.append(d)
        dirs[:] = keep
        rel = os.path.relpath(root, target)
        arc_root = top if rel == "." else top + "/" + rel.replace(os.sep, "/")
        n_files = 0
        for f in sorted(files):
            full = os.path.join(root, f)
            st = os.lstat(full)         # not what os.scandir has at hand: on Windows that has no file number
            if not stat.S_ISREG(st.st_mode) or is_link(full, st):  # links, sockets, devices, pipes
                skipped.append(full)
                continue
            entries.append((full, arc_root + "/" + f, st.st_size, "file", st.st_mtime_ns))
            snapshot.append((full, "file", _identity(st, strict)))
            n_files += 1
        if n_files == 0 and not dirs:
            entries.append((root, arc_root, 0, "dir", 0))
            snapshot.append((root, "dir", None))
    return entries


def _tar_stream(entries, hooks: Hooks, changed: List[str], read: Optional[list] = None):
    """Stream `entries` as a tar through a pipe. Files are opened without following links
    and the tar header is built from the open handle, so a swapped-in link is never read.
    `read` gets the _item_id of each file, from that same handle."""
    errors: list = []
    read_fd, write_fd = os.pipe()
    reader = os.fdopen(read_fd, "rb")
    writer = os.fdopen(write_fd, "wb")

    def _run():
        try:
            with tarfile.open(fileobj=writer, mode="w|", format=tarfile.PAX_FORMAT) as tar:
                for full, arc, size, kind, mtime_ns in entries:
                    if hooks.cancel.is_set():
                        break
                    try:
                        if kind == "dir":
                            ti = tar.gettarinfo(full, arcname=arc)
                            if ti is None or not ti.isdir():
                                raise OSError("is no longer a folder")
                            tar.addfile(_normalize_tarinfo(ti))
                        else:
                            f, st = _open_regular(full)
                            with f:
                                if read is not None:
                                    read.append(_item_id(f.fileno()))
                                ti = tar.gettarinfo(arcname=arc, fileobj=f)
                                if ti.size < size:
                                    raise OSError("became smaller while being read")
                                if ti.size > size or st.st_mtime_ns != mtime_ns:
                                    changed.append(full)
                                ti.size = size          # the header size we promised
                                tar.addfile(_normalize_tarinfo(ti), f)
                    except OSError as e:
                        raise OSError(f"Cannot read {quoted(full)}: {_why(e)}") from e
                    finally:
                        tar.inodes.clear()   # never store hard links; every file carries its data
        except Exception as e:  # noqa: BLE001
            errors.append(e)
        finally:
            try:
                writer.close()
            except Exception:
                pass

    t = threading.Thread(target=_run, daemon=True)
    t.start()
    return reader, t, errors


# -- Deleting originals --------------------------------------------------------

WIPE_CAVEAT = ("Overwriting is best-effort: on SSDs, USB sticks, copy-on-write or journaling file systems, "
               "synced folders and snapshots, older copies of the data can remain. "
               "Full-disk encryption is the reliable protection.")


# The other ways of asking a program to stop: kill or a shutdown, a terminal that is closed, Ctrl+Break on Windows.
STOP_SIGNALS = tuple(getattr(signal, name) for name in ("SIGTERM", "SIGHUP", "SIGBREAK") if hasattr(signal, name))


class HoldInterrupt:
    """From start() to release(), Ctrl+C sets hooks.cancel instead of raising KeyboardInterrupt.

    That exception can come up anywhere, also halfway through overwriting a file, and it would take with it
    the news that there is a finished file. The removal looks at hooks.cancel between two files. Only
    the main thread ever gets Ctrl+C: in any other there is nothing to hold back.

    The engine does it by itself from just before a file is published until it returns, and while it cleans up.
    With `insist` it serves for a whole job and the report that follows, as in the command line: a second
    Ctrl+C does raise KeyboardInterrupt, once, for the steps that do not look at hooks.cancel. Never when there is
    a finished file already.

    The same goes for each of STOP_SIGNALS that the program has made equal to Ctrl+C, as the command line does.
    """

    def __init__(self, hooks: Hooks, insist: bool = False):
        self._hooks, self._old, self.insist = hooks, {}, insist

    def _pressed(self, *_):
        if self.insist and self._hooks.cancel.is_set() and not self._hooks.finished:
            self.insist = False         # what follows is the clean-up
            raise KeyboardInterrupt
        self._hooks.cancel.set()

    def start(self):
        if self._old or threading.current_thread() is not threading.main_thread():
            return
        for number in (signal.SIGINT, *STOP_SIGNALS):
            old = signal.getsignal(number)
            if number == signal.SIGINT:
                ours = old is not None and old != signal.SIG_IGN    # None: handled outside Python, not ours to change
            else:
                ours = old is signal.default_int_handler or isinstance(getattr(old, "__self__", None), HoldInterrupt)
            if ours:
                self._old[number] = old
                signal.signal(number, self._pressed)

    def release(self):
        while self._old:
            number, old = self._old.popitem()
            signal.signal(number, old)


def _write_pass(fd: int, size: int, pattern: Optional[bytes], wrote: List[int]):
    """Overwrite the file once. Each write is added to `wrote`: after the first, the contents are not whole."""
    os.lseek(fd, 0, os.SEEK_SET)
    written = 0
    while written < size:
        n = min(1 << 20, size - written)
        buf = os.urandom(n) if pattern is None else pattern * n
        view = memoryview(buf)
        while view:
            done = os.write(fd, view)
            wrote.append(done)
            view = view[done:]
        written += n
    os.fsync(fd)


def _is_plain(st: os.stat_result) -> bool:
    """A regular file, and not a link."""
    return stat.S_ISREG(st.st_mode) and not is_link("", st)


def _seal(path: str) -> Optional[tuple]:
    """What tells a finished file from any other: size, date and the number the disk knows it by, which
    is None where there are no numbers. None if there is no regular file."""
    try:
        st = os.lstat(path)
    except OSError:
        return None
    if not _is_plain(st):
        return None
    return st.st_size, st.st_mtime_ns, (st.st_dev, st.st_ino) if st.st_ino else None


def _unlink(path: str, st: os.stat_result, folder: bool = False):
    """Remove a file (or an empty folder) that was just checked, also if it is read-only.

    Windows refuses to remove read-only items, and there are plenty (everything under .git/objects). The
    attribute goes first, and comes back if the item stays.
    """
    read_only = getattr(st, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_READONLY
    if read_only and not folder and st.st_nlink > 1:
        _unlink_one_name(path)
        return
    if read_only:
        os.chmod(path, stat.S_IWRITE)
    try:
        if folder:
            os.rmdir(path)
        else:
            os.remove(path)
    except BaseException:
        if read_only:
            try:
                os.chmod(path, stat.S_IREAD)
            except OSError:
                pass
        raise


def _unlink_one_name(path: str):
    """Remove one of the names of a read-only file on Windows, without making it writable for a moment.

    All its names share that attribute, and once this one is gone nobody knows where the others are, to give it
    back to them. Windows can ignore it since 2018, but only when asked in this way.
    """
    import _winapi
    import ctypes
    delete, share_all, open_reparse_point = 0x10000, 7, 0x200000
    handle = _winapi.CreateFile(path, delete, share_all, 0, _winapi.OPEN_EXISTING, open_reparse_point, 0)
    try:
        how = ctypes.c_uint32(0x1 | 0x2 | 0x10)         # delete, at once, also if it is read-only
        disposition_info_ex = 21
        done = ctypes.WinDLL("kernel32").SetFileInformationByHandle(
            ctypes.c_void_p(handle), disposition_info_ex, ctypes.byref(how), ctypes.sizeof(how))
    finally:
        _winapi.CloseHandle(handle)
    if not done:
        raise OSError(errno.EACCES, "it is read-only and has other names, which would stop being read-only", path)


def _open_to_wipe(path: str) -> int:
    """Open a file to overwrite it. On Windows, nobody else can write to it or take its place until it is closed.
    Linux has nothing like that: there the checks around the overwriting are all there is."""
    if os.name != "nt":
        return os.open(path, os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0))
    import _winapi
    import msvcrt
    only_reading = 1                    # what others may still do with it: FILE_SHARE_READ
    handle = _winapi.CreateFile(path, _winapi.GENERIC_READ | _winapi.GENERIC_WRITE, only_reading, 0,
                                _winapi.OPEN_EXISTING, 0, 0)
    try:
        return msvcrt.open_osfhandle(handle, os.O_RDWR | os.O_BINARY)
    except BaseException:
        _winapi.CloseHandle(handle)
        raise


def _wipe_file(path: str, st: os.stat_result) -> bool:
    """Overwrite and remove a file that was just checked. False if it was only removed, because it has other names.
    Raises _Erased if it stays although its contents are gone, or part of them, and _Superseded if something new
    was saved in its place once they were."""
    if st.st_nlink > 1:
        # Data that other names share: overwriting would damage those. Just remove the name.
        _unlink(path, st)
        return False
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    wrote: List[int] = []
    try:
        fd = _open_to_wipe(path)
        try:
            fst = os.fstat(fd)
            if (fst.st_ino, fst.st_dev) != (st.st_ino, st.st_dev):
                raise OSError(errno.EBUSY, "file was replaced while wiping", path)
            if (fst.st_size, fst.st_mtime_ns, fst.st_nlink) != (st.st_size, st.st_mtime_ns, st.st_nlink):
                raise OSError(errno.EBUSY, "it changed after it was read", path)
            for pattern in (b"\x00", b"\xff", None):
                _write_pass(fd, fst.st_size, pattern, wrote)
            if os.fstat(fd).st_size != fst.st_size:         # emptying it would take with it what they wrote
                raise OSError(errno.EBUSY, "another program is writing to it", path)
            os.ftruncate(fd, 0)
            os.fsync(fd)
        finally:
            os.close(fd)
        # From here on others can write again, and many programs save by putting a new file in the old one's place.
        now = os.lstat(path)
        if not (_is_plain(now) and os.path.samestat(now, fst) and now.st_size == 0):
            raise _Superseded(errno.EBUSY, "something new was saved there meanwhile", path)
        os.remove(path)
    except _Superseded:
        raise
    except OSError as e:
        if wrote and isinstance(e, FileNotFoundError):
            return True                 # somebody else removed the name of what was already erased
        if wrote:
            err = _Erased(e.errno, e.strerror or str(e), path)
            err.whole = sum(wrote) >= st.st_size
            raise err from e
        try:
            os.chmod(path, stat.S_IMODE(st.st_mode))        # it stays whole, so it stays as it was
        except OSError:
            pass
        raise
    return True


class _Removal:
    """What came of removing an original."""

    def __init__(self):
        self.removed = 0                # files that are gone because they were removed here
        self.vanished = 0               # files that were already gone when it was their turn
        self.folders = 0                # folders removed here
        self.whole = False              # the item itself was removed here, with everything that was still in it
        self.stopped = False            # asked to stop before the end
        self.spoiled = False            # stopped because the encrypted file is no longer the one that was checked
        self.left: list = []            # (path, why): still there, and whole
        self.erased: list = []          # (path, why, whole): still there, but its contents are gone, or a part
        self.shared: list = []          # (path, number): removed without being overwritten, it has other names
        self.ctimes: dict = {}          # number of a file that has lost a name here -> its new ctime
        self.at = ""                    # the file being removed right now

    @property
    def touched(self) -> bool:
        return bool(self.removed or self.folders or self.erased)


def _remove_file(path: str, known: tuple, wipe: bool, out: _Removal):
    """Remove one file, but only if it is still exactly what was encrypted (its _identity)."""
    out.at, fd = path, None
    try:
        st = os.lstat(path)
        number = (st.st_dev, st.st_ino)
        if number in out.ctimes:
            known = (*known[:2], out.ctimes[number], known[3])
        if not _is_plain(st) or _identity(st) != known:
            raise OSError(errno.EBUSY, "it changed after it was read", path)
        if st.st_nlink > 1 and known[2] is not None:
            fd = os.open(path, os.O_RDONLY)                 # losing a name changes the ctime the others show
        if not wipe:
            _unlink(path, st)
        elif _wipe_file(path, st):
            out.shared = [s for s in out.shared if s[1] != number]      # this was the last name: all is overwritten
        else:
            out.shared.append((path, number))
        if fd is not None:
            out.ctimes[number] = os.fstat(fd).st_ctime_ns
    except FileNotFoundError:
        out.vanished += 1
    except _Superseded as e:
        out.removed += 1
        out.left.append((path, e.strerror))
    except _Erased as e:
        out.erased.append((path, e.strerror, e.whole))
    except OSError as e:
        out.left.append((path, _why(e)))
    else:
        out.removed += 1
    finally:
        if fd is not None:
            os.close(fd)
    out.at = ""


def _remove_folder(src: str, snapshot, wipe: bool, hooks: Hooks, out: _Removal, intact: Callable[[], bool]):
    """Remove the files that were encrypted and then the folders that are empty and were there at the scan.

    Never a whole tree at once: a file saved in it a moment ago is in no encrypted copy. `intact`: whether the
    encrypted file is still the one that was checked. A long removal gives it time to change, or to go.
    """
    def linked(folder):
        # A folder that was moved away and replaced by a link leads to files that look the same.
        return any(is_link(p) for p in _lineage(folder) if len(p) >= len(src))

    left = out.left
    folders, current, usable = {src}, None, False
    for full, kind, known in snapshot:
        folder = full if kind == "dir" else os.path.dirname(full)
        if folder != current:           # the files of one folder come one after another
            current, usable = folder, not linked(folder)
            folders.update(p for p in _lineage(folder) if len(p) >= len(src))
            if not usable:
                left.append((folder, "it is reached through a link now"))
        if kind == "dir" or not usable:
            continue
        if hooks.cancel.is_set():
            out.stopped = True
            return
        if not intact():
            out.spoiled = True
            return
        _remove_file(full, known, wipe, out)
    explained = {item[0] for item in left + out.erased} | folders
    for folder in sorted(folders, key=len, reverse=True):       # a folder comes after everything in it
        if linked(folder):
            continue
        try:
            names = os.listdir(folder)
            if not names:
                _unlink(folder, os.lstat(folder), folder=True)      # refuses if something arrived since
                out.folders += 1
                out.whole = folder == src
        except FileNotFoundError:
            continue
        except OSError as e:
            left.append((folder, _why(e)))
            continue
        for p in (os.path.join(folder, n) for n in sorted(names)):
            if p not in explained:
                left.append((p, "it appeared after the folder was read"))


def _source_unchanged(src: str, is_dir: bool, snapshot, strict: bool = True, ours: str = "") -> bool:
    """Is the source still what `snapshot` says? Without `strict`, for an original that stays, only the size and
    date of its files count, and the file being written now (`ours`), which can be inside, does not."""
    try:
        if not is_dir:
            return _identity(os.stat(src), strict) == snapshot
        links: List[str] = []
        now: list = []
        _scan_dir(src, links, now, strict)
        if strict:
            return now == snapshot and not links

        def files(items) -> dict:       # by its name, which nobody else has: its path can be written in other ways
            return {p: known for p, kind, known in items
                    if kind == "file" and os.path.basename(p) != os.path.basename(ours)}
        return files(now) == files(snapshot)
    except OSError:
        return False


def _still_whole(src: str, is_dir: bool, snapshot) -> bool:
    """For after an error nobody expected, so nothing may fail here: whether the original is there, exactly as it was."""
    try:
        return _source_unchanged(src, is_dir, snapshot)
    except Exception:  # noqa: BLE001
        return False


def _dispose_original(src: str, is_dir: bool, mode: str, snapshot, changed: bool,
                      skipped: List[str], proven, res: Result, hooks: Hooks):
    """Remove the original only when every precondition holds; otherwise keep it and say why.

    `proven` is the seal of the encrypted file that passed the full check (see _seal).
    """
    res.original = "kept"
    if mode == "keep":
        return

    def intact() -> bool:
        return proven is not None and _seal(res.output) == proven

    stopped = "it was stopped before the original was removed"
    not_proven = "the encrypted file on disk is not the one that passed the check"
    reason = None
    if hooks.cancel.is_set():
        reason = stopped
    elif is_link(src):
        reason = "it is a link"
    elif skipped:
        reason = "some items (links or special files) were not included in the encrypted file"
    elif changed or not _source_unchanged(src, is_dir, snapshot):
        reason = "it changed while it was being encrypted"
    elif not intact():
        reason = not_proven
    elif hooks.cancel.is_set():
        reason = stopped
    files = [e[0] for e in snapshot if e[1] == "file"] if is_dir else [src]
    was = _item_at(src)
    if was is None:
        res.taken, res.vanished = "all", max(len(files), 1)
        res.warn("The original was no longer there when it was going to be removed: somebody else moved or removed "
                 f"it, or its drive is not connected. The encrypted file is finished: {quoted(res.output)}", "vanished")
        return
    if reason:
        res.warn(f"Original kept: {reason}.", "original kept")
        res.vanished = sum(not os.path.lexists(p) for p in files)
        if res.vanished:
            res.taken = "part"
            _warn_vanished(res, len(files))
        return

    hooks.progress(1.0, "Removing original", force=True)
    if mode == "trash":
        _recycle_original(src, was, snapshot if is_dir else [(src, "file", snapshot)], res)
        return

    wipe = mode == "wipe"
    out = _Removal()
    try:
        if is_dir:
            _remove_folder(src, snapshot, wipe, hooks, out, intact)
        else:
            _remove_file(src, snapshot, wipe, out)
            out.whole = out.removed == 1 and not out.left
    except KeyboardInterrupt:           # HoldInterrupt keeps Ctrl+C out, so this came some other way
        hooks.cancel.set()
        out.stopped = True
        if out.at and not os.path.lexists(out.at):
            out.removed += 1            # it came just after that file, before it was counted
    except Exception as e:  # noqa: BLE001
        out.left.append((src, _why(e)))
    _report_removal(src, is_dir, wipe, out, len(files), res, stopped, not_proven)


def _recycle_original(src: str, was: tuple, snapshot, res: Result):
    """Move the original to the bin, and say where it is: nobody else knows when that fails. `was`: its _identity."""
    place, why = None, ""
    try:
        place = _send2trash(src)
    except (Exception, KeyboardInterrupt) as e:  # noqa: BLE001
        why = _why(e)
    now = _item_at(src)
    # What is there can be something new, saved while the original was moved. Only its number can tell, if it has one.
    new = now is not None and None not in (now[3], was[3]) and now[3] != was[3]
    there = now is not None and not new
    # Only _recycle says where the item went. Send2Trash, used elsewhere, returns nothing.
    if not why and (os.path.lexists(place) if place else place is None and not there):
        res.original = "trashed"
        if now is not None:
            res.warn(f"The original is in the {_TRASH_NAME}. Something new was saved in its place, and is not in the "
                     f"encrypted file: {quoted(src)}", "changed")
        return
    if not there:
        res.original, res.unconfirmed = "trashed", True
        res.warn(f"It could not be confirmed that the original is in the {_TRASH_NAME}{f' ({why})' if why else ''}, and "
                 f"it is no longer in its place. Look for it there. If it is missing, the encrypted file is "
                 f"the only copy: {quoted(res.output)}", "unconfirmed")
        if new:
            res.warn(f"Something new was saved in the place of the original, and is not in the encrypted file: "
                     f"{quoted(src)}", "changed")
        return
    why = why or "it is still in its place"
    gone = sum(not os.path.lexists(e[0]) for e in snapshot)
    if not gone:
        res.warn(f"Original kept: it could not be moved to the {_TRASH_NAME} ({why}). This drive "
                 f"may have no {_TRASH_NAME}, or the item may be too big for it.", "original kept")
        return
    res.original = "partly removed"
    res.warn(f"The original could not be moved to the {_TRASH_NAME} completely ({why}). Gone from their place: {gone} "
             f"of {len(snapshot)} items. This drive may have no {_TRASH_NAME}, or the item may be too big for it. "
             + _only_copy(res), "partly removed")


def _only_copy(res: Result) -> str:
    return ("The encrypted file was fully checked and is now the only copy of what was removed. "
            f"Keep it, and do not replace it: {quoted(res.output)}")


def _warn_vanished(res: Result, total: int):
    """Somebody else took the original, or a part of it: see Result.taken."""
    what, it = "The original is no longer in its place", "it"
    if res.taken == "part":
        what, it = f"{res.vanished} of the {total} files of the original are no longer in their place", "them"
    elif res.original == "partly removed":
        what = "What was left of the original is no longer in its place"
    res.warn(f"{what}: somebody else moved or removed {it}, or the drive is not connected.", "vanished")


def _report_removal(src: str, is_dir: bool, wipe: bool, out: _Removal, total: int, res: Result, stopped: str,
                    not_proven: str):
    """Say what came of deleting or overwriting the original, without claiming more than what was done here."""
    left, erased = ([], []) if out.whole else (out.left, out.erased)
    res.vanished = out.vanished
    if out.whole or os.path.lexists(src):
        res.taken = "part" if out.vanished else ""
    else:                                       # what was not removed here, somebody else took
        res.taken = "all"
        res.vanished = max(out.vanished, 0 if out.touched else 1)
    kept = "Original kept" if res.taken != "all" else "The original was not removed here"
    if out.whole:
        # "wiped" says that everything was overwritten.
        res.original = "wiped" if wipe and not out.shared else "deleted"
        if os.path.lexists(src):
            res.warn(f"The original was removed. Something new was saved in its place, and is not in the encrypted "
                     f"file: {quoted(src)}", "changed")
    elif out.touched:
        res.original = "partly removed"
        how = f": it was stopped after {out.removed} of {total} files" if out.stopped or out.spoiled else ""
        if out.spoiled:
            res.warn(f"The original was only partly removed{how}, because the encrypted file on disk is no longer the "
                     "one that passed the check. What was removed may not be anywhere else: check that file now with "
                     f"Verify, and do not remove anything else: {quoted(res.output)}", "partly removed")
        elif out.removed or out.folders:        # if something is only erased, the line below says it all
            res.warn(f"The original was only partly removed{how}. Anything new or changed is not in the "
                     f"encrypted file and was left in place. {_only_copy(res)}", "partly removed")
    elif out.stopped or out.spoiled:
        res.warn(f"{kept}: {stopped if out.stopped else not_proven}.", "original kept")
    elif left:
        res.warn(f"{kept}: it could not be removed ({left[0][1].rstrip('.')}).", "original kept")
        if not is_dir:
            left = []                   # one file, one reason: said above
    if res.taken:
        _warn_vanished(res, total)
    if wipe and out.removed > len(out.shared):      # something was overwritten
        res.warn(WIPE_CAVEAT, "wipe caveat")
    _list_some([quoted(path) for path, _number in out.shared], res,
               "Removed but not overwritten, because it has other names (hard links): {}",
               "...and {} more files removed but not overwritten.", "not overwritten")
    _list_some([(("The contents of this file are" if whole else "Part of the contents of this file is")
                 + f" already erased, but it could not be removed ({why.rstrip('.')}): {quoted(path)}. "
                   f"The only copy is the encrypted file: {quoted(res.output)}") for path, why, whole in erased],
               res, "{}", "...and {} more files whose contents are already erased.", "erased")
    _list_some([f"({why.rstrip('.')}): {quoted(path)}" for path, why in left], res, "Not removed {}",
               "...and {} more items not removed.", "not removed")


def _list_some(items: list, res: Result, each: str, more: str, kind: str):
    """A warning for each of the first ten, and one with how many more there are."""
    for item in items[:10]:
        res.warn(each.replace("{}", item), kind)
    if len(items) > 10:
        res.warn(more.replace("{}", str(len(items) - 10)), kind)


# -- Verification of a freshly written file --------------------------------------

def _drop_cache(fd: int):
    try:
        os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)   # read it back from the disk, not from RAM
    except (AttributeError, OSError):
        pass


# -- Decoding an .enc file -------------------------------------------------------

class _Payload:
    """One .enc file opened for reading: chunk authentication, decoder, size guard."""

    def __init__(self, fin, raw_header: bytes, header: dict, hooks: Hooks, limits: Limits,
                 total: int, stage: str, aesgcm: AESGCM, exact_len: Optional[int] = None, span=(0.0, 0.99)):
        self.hooks, self.header = hooks, header
        lo, hi = span
        self.reader = _ChunkDecryptReader(
            fin, aesgcm, _aad_base(raw_header), header["nonce_prefix"], header["chunk_size"], hooks,
            on_consumed=lambda n: hooks.progress(lo + (hi - lo) * min((HEADER_SIZE + n) / total, 1.0), stage))
        self.stream = _make_decompress_stream(self.reader, header["codec"], header["chunk_size"], limits)
        deadline = time.monotonic() + limits.max_seconds if limits.max_seconds else None
        if exact_len is not None:
            cap = exact_len
        else:
            cap = min(limits.max_total_bytes, header["orig_size"] + _STREAM_SLACK)
        self.guard = _Guarded(self.stream, hooks, cap, deadline)
        self.is_tar = False

    def sniff(self) -> bool:
        """Read the first 512 bytes (this also proves the password) and put them back."""
        prefix = _read_exact(self.guard, 512)
        self.is_tar = len(prefix) >= 262 and prefix[257:262] == b"ustar"
        self.guard.unread(prefix)
        return self.is_tar

    def drain(self):
        while True:
            self.hooks.check()
            if not self.guard.read(1 << 20):
                break

    def finish(self):
        """For when everything was read: check that nothing follows, and authenticate the terminal chunk
        (completeness)."""
        if self.guard.read(1):
            raise ValueError("Unexpected extra data after the end of what this file holds.")
        self.reader.finish()

    def close(self):
        try:
            self.stream.close()
        except Exception:
            pass


def _open_payload(fin, raw_header: bytes, header: dict, hooks: Hooks, limits: Limits, total: int, stage: str,
                  password: str, kf: Optional[_KeyFile], res: Result) -> _Payload:
    """Find the key and return the file with its first bytes read (sniff), which proves it. InvalidTag if none opens
    the first block; if that one opens, the password is right and what fails afterwards is damage.

    Some systems and keyboards write \u00e9 as one character and others as two, and what is typed looks the same. So if
    the password as it was typed does not open the file, it is tried in the other forms: two more at most, and none if
    it is plain ASCII. When encrypting it is always used as it was typed.
    """
    keys = [None] if kf is None else [k for k in (kf.digest, kf.as_it_is) if k is not None]
    failed: Exception = InvalidTag()
    try:
        for form in dict.fromkeys((password, *(unicodedata.normalize(f, password) for f in ("NFC", "NFD")))):
            hooks.check()
            hooks.progress(0.0, "Deriving key", force=True)
            try:
                base = derive_key(form, header["salt"], header["time_cost"], header["memory_cost"],
                                  header["parallelism"])
            except NotEnoughMemory:
                raise NotEnoughMemory(
                    f"Not enough free memory: this file needs {header['memory_cost'] // 1024} MB to be opened, because "
                    "of the protection level it was encrypted with. Close other programs and try again, or use a "
                    "computer with more memory.") from None
            try:
                for k in keys:                  # the slow part is above: a second key file costs nothing
                    key = base if k is None else _mix_keyfile(base, k)
                    fin.seek(HEADER_SIZE)
                    pl = _Payload(fin, raw_header, header, hooks, limits, total, stage, AESGCM(bytes(key)))
                    _zero(key)
                    try:
                        pl.sniff()
                    except BaseException as e:
                        pl.close()
                        if not isinstance(e, InvalidTag) or pl.reader.opened:
                            raise
                        failed = e
                        continue
                    if kf is not None and k is kf.as_it_is:
                        res.warn("This file was encrypted when another program, such as an editor, had already changed "
                                 "the key file. It only opens with the key file exactly as it is now: keep a copy, and "
                                 "do not save it again.", "key file altered")
                    return pl
            finally:
                _zero(base)
    finally:
        for k in keys:
            _zero(k)
    if kf is not None and kf.digest is None:
        raise FormatError(f"{KEYFILE_ALTERED} (Or the password is wrong.)")
    raise failed


class _HashTap:
    """Hashes and counts everything read through it (used to check a freshly written file)."""

    def __init__(self, guard: _Guarded):
        self._g, self.digest, self.count, self.limit = guard, hashlib.sha256(), 0, guard.limit

    def read(self, n=-1):
        data = self._g.read(n)
        self.digest.update(data)
        self.count += len(data)
        return data

    def allow(self, n: int):
        pass    # the exact length is known here, no allowance is needed

    def close(self):
        pass


def _key_again(raw_header: bytes, password: str, keyfile: Optional[str]) -> AESGCM:
    """The key, got as somebody who opens the file gets it: from the header it has on the disk, the password and the key
    file as it is now. The one in memory proves nothing about them. ValueError if it cannot be got."""
    header, digest = _parse_header(raw_header), None
    if header["keyfile"]:
        try:
            digest = load_keyfile(keyfile)
        except FormatError as e:
            raise ValueError(f"the key file could not be read again: {e}")
    try:
        key = derive_key(password, header["salt"], header["time_cost"], header["memory_cost"], header["parallelism"],
                         digest)
    except NotEnoughMemory:
        raise ValueError(f"there was not enough free memory, {header['memory_cost'] // 1024} MB, to open it as you "
                         "would. Close other programs and try again") from None
    finally:
        _zero(digest)
    aesgcm = AESGCM(bytes(key))
    _zero(key)
    return aesgcm


def _roundtrip_check(path: str, raw_header: bytes, aesgcm: AESGCM, expected_len: int,
                     expected_sha: bytes, hooks: Hooks, lo: float, hi: float, tarred: bool = False,
                     key_again: Optional[Callable[[bytes], AESGCM]] = None):
    """Decrypt + decode the finished file completely and compare it with what was read.

    An archive is also walked with the very code that restores it, under the same limits, so a
    file that passes here is one decrypt_path will accept (names, depth, entry count, sizes).
    `key_again`: when the original is going to be removed, what gives the key to use instead of `aesgcm`, from the
    header that is on the disk (see _key_again).
    """
    opened = True
    try:
        total = max(os.path.getsize(path), 1)
        with open(path, "rb") as f:
            _drop_cache(f.fileno())
            on_disk = f.read(HEADER_SIZE)
            if on_disk != raw_header:
                raise ValueError("its header is not the one that was written")
            header = _parse_header(on_disk)
            if key_again is not None:
                aesgcm, opened = key_again(on_disk), False
            pl = _Payload(f, on_disk, header, hooks, Limits(), total, "Verifying",
                          aesgcm=aesgcm, exact_len=expected_len, span=(lo, hi))
            tap = _HashTap(pl.guard)
            try:
                if tarred:
                    ex = _Extractor(None, tap, hooks, Limits(), Result(),
                                    written_cap=header["orig_size"] + _STREAM_SLACK)
                    ex.run()
                    if ex.ignored:
                        raise ValueError(f"{ex.ignored} item(s) inside would not be restored")
                    _check_size_match(header, ex.content, ex.links, True)
                while True:
                    hooks.check()
                    if not tap.read(1 << 20):
                        break
                pl.reader.finish()
            finally:
                opened = opened or pl.reader.opened
                pl.close()
        if tap.count != expected_len or tap.digest.digest() != expected_sha:
            raise ValueError("the decrypted data does not match what was read")
    except Cancelled:
        raise
    except (InvalidTag, ValueError, OSError) as e:
        why = str(e) or ("a block failed its integrity check" if isinstance(e, InvalidTag) else type(e).__name__)
        if isinstance(e, InvalidTag) and not opened:
            why = "it could not be opened with the password" + " and the key file" * header["keyfile"]
        raise RuntimeError(f"Verification of the encrypted file failed ({why.rstrip('.')}). "
                           "The original was not touched.")


def _check_and_seal(path: str, check: Callable[[str], None]) -> tuple:
    """Run the full check on `path` and return the seal of the file that passed it.

    The seal is taken before the check: taken only afterwards, it could belong to a file that was put there
    in the meantime. Some network drives still correct the date of a file just after it is closed, so
    a different seal gets one more try, which is the full check again.
    """
    for _ in range(2):
        seal = _seal(path)
        check(path)
        if seal is not None and _seal(path) == seal:
            return seal
    raise RuntimeError("Verification of the encrypted file failed (something changed it while it was being "
                       "checked). The original was not touched.")


def _seal_published(path: str, seal: tuple, check: Callable[[str], None]) -> Optional[tuple]:
    """The seal of the file that passed the check, now that it has its final name. None if it is not that file.

    Some file systems (FAT, some network drives) know a renamed file by another number. With the same size
    and date but another number, only the full check can tell whether it is the same file.
    """
    now = _seal(path)
    if now == seal or now is None or now[:2] != seal[:2]:
        return seal                     # the comparison just before the removal settles the other two cases
    try:
        return _check_and_seal(path, check)
    except (Cancelled, RuntimeError, OSError):
        return None


# -- Archive reading + safe extraction -----------------------------------------

_SPARSE = "The archive inside holds a sparse file (one stored as a map of its pieces). This app never writes them."


class _PaxRecords(dict):
    """The PAX records of an archive. tarfile puts them here before it reads the map of a sparse file, which can be
    made to be endless, so this is where such an entry is refused."""

    def __setitem__(self, key, value):
        if key.startswith("GNU.sparse."):
            raise FormatError(_SPARSE)
        super().__setitem__(key, value)

    def copy(self):
        return _PaxRecords(self)


def _tarinfo_class(limits: Limits):
    """The class that reads the headers of one archive. tarfile reads PAX and long-name records completely into memory,
    whatever their size and number, and keeps the global ones until the end: here they are refused before that. The size
    of the entries themselves is looked at in _Extractor._entry."""
    class _SafeTarInfo(tarfile.TarInfo):
        in_a_row = shared = shared_bytes = 0        # of this archive: each one gets a class of its own

        @classmethod
        def fromtarfile(cls, tarfile_):
            try:
                return super().fromtarfile(tarfile_)
            except (tarfile.InvalidHeaderError, tarfile.TruncatedHeaderError) as e:
                # After the first entry, tarfile would take it for the end of the archive and say nothing.
                raise FormatError(f"The archive inside is damaged ({e}).") from e

        def _proc_member(self, tarfile_):
            cls = type(self)
            if self.size < 0:
                raise FormatError("The archive inside is damaged (an entry with a negative size).")
            if self.type == tarfile.GNUTYPE_SPARSE:
                raise FormatError(_SPARSE)
            if self.type not in _META_TYPES:
                cls.in_a_row = 0
                return super()._proc_member(tarfile_)
            if self.size > limits.max_header_bytes:
                raise LimitExceeded(f"The archive has an oversized header record ({size_str(self.size)}).")
            cls.in_a_row += 1                       # all of them are in memory until the entry they belong to
            if self.type == tarfile.XGLTYPE:
                cls.shared += 1
                cls.shared_bytes += self.size
            if (cls.in_a_row > _META_CHAIN or cls.shared > limits.max_global_headers
                    or cls.shared_bytes > limits.max_global_bytes):
                raise LimitExceeded("The archive has too many header records.")
            return super()._proc_member(tarfile_)
    return _SafeTarInfo


_WINDOWS = os.name == "nt"
# A name inside an archive is split at '/' only (that is all this app ever writes). On Windows a
# backslash in it is therefore part of a Linux file name, and is replaced like any other character
# Windows cannot store: no component that reaches the file system contains a separator.
_WIN_BAD_CHARS = set('<>:"|?*\\/') | {chr(i) for i in range(32)}
_WIN_RESERVED = {"con", "prn", "aux", "nul", "conin$", "conout$",
                 *(f"com{i}" for i in "123456789\u00b9\u00b2\u00b3"),
                 *(f"lpt{i}" for i in "123456789\u00b9\u00b2\u00b3")}


def _win_safe_name(part: str) -> str:
    """One path component made acceptable to Windows (which refuses a:b, 'aux', 'name.' ...)."""
    q = "".join("_" if c in _WIN_BAD_CHARS else c for c in part).rstrip(" .")
    if not q:
        q = "_"
    if q.split(".")[0].rstrip(" ").lower() in _WIN_RESERVED:    # "aux", "AUX.txt", "aux .txt"
        q = "_" + q
    return q


def _name_units(name: str, windows: bool) -> int:
    """Length of a name the way the file system counts it: UTF-16 units on Windows, bytes elsewhere."""
    if windows:
        return len(name.encode("utf-16-le", "surrogatepass")) // 2
    try:
        return len(name.encode("utf-8", "surrogateescape"))
    except UnicodeEncodeError:
        return len(name.encode("utf-8", "surrogatepass"))


def _fit_name(name: str, marker: str = "", windows: Optional[bool] = None, limit: int = 255) -> str:
    """name + marker, with the name shortened (its extension kept if possible) until the file
    system can store the result."""
    if windows is None:
        windows = _WINDOWS
    if _name_units(name + marker, windows) <= limit:
        return name + marker
    root, ext = os.path.splitext(name)
    if _name_units(ext + marker, windows) >= limit // 2:      # no real extension, just a long name with a dot
        root, ext = name, ""
    while root and _name_units(root + ext + marker, windows) > limit:
        root = root[:-1]
    return (root or "_") + ext + marker


def _safe_parts(name: str, limits: Limits, windows: Optional[bool] = None,
                fit: bool = False) -> Optional[List[str]]:
    """Split an archive path into safe components, or None if it must not be restored.

    Rejects absolute paths, '..' and NUL; limits path length and depth (LimitExceeded beyond them).
    With windows=True (the default on Windows) components Windows cannot store are renamed rather
    than dropped: an archive made on Linux must still restore completely. No component keeps a
    ':' or a backslash, so none can name a drive, a stream or another folder.
    A component longer than the file system allows raises LimitExceeded, or with fit=True (used
    when restoring) is shortened.
    """
    if windows is None:
        windows = _WINDOWS
    if "\x00" in name:
        return None
    if name.startswith("/"):
        return None
    if len(name) > limits.max_path_len:
        raise LimitExceeded(f"An entry has a path longer than {limits.max_path_len} characters.")
    parts = [p for p in name.split("/") if p not in ("", ".")]
    if not parts or ".." in parts:
        return None
    if len(parts) > limits.max_depth:
        raise LimitExceeded(f"An entry is nested deeper than {limits.max_depth} folders.")
    if windows:
        parts = [_win_safe_name(p) for p in parts]
    for i, p in enumerate(parts):
        if _name_units(p, windows) > limits.max_component_len:
            if not fit:
                raise LimitExceeded(f"An entry has a name longer than the {limits.max_component_len} "
                                    f"{'characters' if windows else 'bytes'} a file system stores.")
            parts[i] = _fit_name(p, "", windows, limits.max_component_len)
    return parts


def _folders_entered(folder: List[str], before: List[str]) -> int:
    """How many folders an entry in `folder` may need created, when the one before it was in `before`. In the order a
    folder is walked, which is how archives are written, they add up to exactly the folders there are; in any other
    order, to more. So nothing has to be remembered, and it is the same when nothing is written (verify)."""
    same = itertools.takewhile(lambda pair: pair[0] == pair[1], zip(folder, before))
    return len(folder) - sum(1 for _ in same)


def _preflight(entries, orig_size: int, limits: Limits):
    """Refuse, before any work, a source the restore step would not accept.

    The restore limits are deliberately strict (they also face damaged or hostile files), so the
    same limits are applied here: nothing may be written that this app would later refuse to open.
    """
    if orig_size > MAX_ORIG_SIZE:
        raise LimitExceeded(f"This is {size_str(orig_size)}; one encrypted file holds at most "
                            f"{size_str(MAX_ORIG_SIZE)}. Split it into smaller parts first.")
    if not entries:
        return
    if len(entries) > limits.max_entries:
        raise LimitExceeded(f"This folder holds {len(entries):,} items; one encrypted file holds at most "
                            f"{limits.max_entries:,}. Encrypt its subfolders separately.")
    folders, at = 0, []
    for full, arc, size, _kind, _mtime in entries:
        try:
            # Names come from this file system, so they fit it (a system with a shorter limit shortens
            # them when restoring). Path length and depth are refused by the restore step: check those.
            parts = _safe_parts(arc, limits, windows=False, fit=True)
        except LimitExceeded as e:
            raise LimitExceeded(f"Cannot encrypt {quoted(_show(full, 160))}: {str(e)[0].lower()}{str(e)[1:]} "
                                "Shorten or flatten it and try again.") from None
        if parts is None:
            raise LimitExceeded(f"Cannot encrypt {quoted(_show(full, 160))}: its name cannot be stored safely.")
        if size > limits.max_file_bytes:
            raise LimitExceeded(f"Cannot encrypt {quoted(_show(full, 160))}: it is larger than "
                                f"{size_str(limits.max_file_bytes)}.")
        folders += _folders_entered(parts[:-1], at)
        at = parts[:-1]
    if folders > limits.max_entries:
        raise LimitExceeded(f"This folder holds more than {limits.max_entries:,} folders, the most for one encrypted "
                            "file. Encrypt its subfolders separately.")


class _Extractor:
    """Walks a tar stream and (optionally) restores it below `dest`.

    Restores regular files and folders only, created exclusively with private permissions (see
    _create_exclusive). Links, devices and anything else are not restored. With dest=None nothing is
    written (verify mode) but every limit and check still applies.

    Nothing it remembers can grow without a limit, because whoever made the archive chooses what is in it.
    """

    def __init__(self, dest: Optional[str], guard: _Guarded, hooks: Hooks, limits: Limits,
                 res: Result, written_cap: int, keep_partial: bool = False,
                 windows: Optional[bool] = None, zone: int = 0):
        self.dest, self.guard, self.hooks, self.limits, self.res = dest, guard, hooks, limits, res
        self.written_cap = written_cap
        self.keep_partial = keep_partial   # salvage: keep the readable start of a file cut short by damage
        self.zone = zone                   # the mark every restored file gets, see _download_zone
        self.unmarked = False              # and whether some file could not get it
        self.windows = _WINDOWS if windows is None else windows
        self.names: List[str] = []         # top-level names, in archive order
        self.partial_files: List[str] = []
        self.done_files = 0                # files written completely
        self.renamed = 0                   # entries renamed because this system cannot store their name
        self._dir_alias: dict = {}         # (parent, name) -> the name a folder got when a file had it
        self._inside: list = []            # the folder in use and the ones above it: (name in the archive, its path)
        self._noted = 0                    # bytes of memory, about, that _dirs and _dir_alias take
        self._undated = 0                  # folders that will not get their date, because there was no room for it
        self._new = 0                      # files and folders created
        self.listed = 0         # entries of any kind, also the ones that are not restored
        self.implied = 0        # folders that no entry stands for, only the path of another one
        self._at: List[str] = []           # the folder of the entry before
        self.regular = 0        # regular files listed in the archive
        self.files = self.folders = 0
        self.content = 0        # sum of the sizes of regular files listed in the archive
        self.written = 0        # bytes actually written (hard-link copies included)
        self.links = False      # the archive holds links (old archives from the original script)
        self.nested = False
        self.ignored = 0
        self._dirs: dict = {}              # folder -> its date, set at the end

    # -- helpers
    def _ignore(self, name: str, why: str):
        self.ignored += 1
        _add_warning(self.res, f"Ignored {why}: {quoted(_show(name))}")

    def _room_for(self, *texts: str) -> bool:
        """Whether these may be noted down until the end of the archive, which can name millions of folders."""
        size = 200 + sum(map(sys.getsizeof, texts))         # 200: what a dictionary needs for each thing, about
        if self._noted + size > self.limits.max_noted_bytes:
            return False
        self._noted += size
        return True

    def _check_space(self):
        """Before each new file or folder: they take space of their own, also if they are empty, and the header does not
        count it. So now and then this looks whether what is still to come fits."""
        self._new += 1
        if self._new % _SPACE_EVERY:
            return
        try:
            free = shutil.disk_usage(self.dest).free
        except OSError:
            return
        # Less than what has to be free at the start, because these files and folders are what that is for.
        if free < max(self.written_cap - self.written, 0) + self.limits.free_space_margin // 4:
            raise LimitExceeded(f"Stopped before the disk was full: {size_str(free)} are free, and the rest does not "
                                "fit. Files and folders take some space of their own, besides their contents. Free some "
                                "space or pick another destination and try again.")

    def _subfolder(self, parent: str, name: str) -> str:
        """The path of the folder `name` inside `parent`, created if it is not there."""
        path = os.path.join(parent, self._dir_alias.get((parent, name), name))
        self._check_space()
        try:
            os.mkdir(path, 0o700)
        except FileExistsError:
            if is_link(path) or not os.path.isdir(path):
                # A file already has this name: two names that differ only in case, or that
                # became equal when they were adapted to this system. Keep both.
                path = self._unique(path)
                os.mkdir(path, 0o700)
                if self._room_for(parent, name):    # if not, and the archive comes back to it, it gets one more folder
                    self._dir_alias[(parent, name)] = os.path.basename(path)
                _add_warning(self.res, f"A file and a folder share the name {quoted(_show(name))}; the folder "
                                       f"was saved as {quoted(_show(os.path.basename(path)))}.")
        return path

    def _enter(self, folder: List[str]) -> str:
        """The path of `folder`, created if it is not there. Only the part that is not the same as the last time is
        walked: thousands of files in a row go to one folder, which can be very deep."""
        same = sum(1 for _ in itertools.takewhile(lambda pair: pair[0][0] == pair[1], zip(self._inside, folder)))
        del self._inside[same:]
        path = self._inside[-1][1] if self._inside else self.dest
        for name in folder[same:]:
            path = self._subfolder(path, name)
            self._inside.append((name, path))
        return path

    @staticmethod
    def _unique(path: str) -> str:
        """A numbered variant of `path`, which is taken. An archive can give one name to all its entries: trying the
        numbers one by one would take hours, so they are doubled until one is free, and then the gap is halved."""
        directory, name = os.path.split(path)

        def variant(i: int) -> str:
            return os.path.join(directory, _numbered(name, i))
        taken, free = 0, 1
        while os.path.lexists(variant(free)):
            taken, free = free, free * 2
        while free - taken > 1:
            middle = (taken + free) // 2
            if os.path.lexists(variant(middle)):
                taken = middle
            else:
                free = middle
        return variant(free)

    def _new_file(self, parts: List[str]):
        path = os.path.join(self._enter(parts[:-1]), parts[-1])
        self._check_space()
        try:
            return path, _create_exclusive(path)
        except (FileExistsError, PermissionError):      # the second: Windows, if what has the name is a folder
            if not os.path.lexists(path):
                raise
            alt = self._unique(path)
            _add_warning(self.res, "Two entries share one name; the second was saved as "
                                   f"{quoted(_show(os.path.basename(alt)))}.")
            return alt, _create_exclusive(alt)

    def _account(self, n: int):
        self.written += n
        if self.written > self.written_cap:
            raise LimitExceeded("The archive writes more data than the file's header says. "
                                "Stopped before it could fill the disk.")

    # -- entry kinds
    def _make_dir(self, parts, m):
        path = self._enter(parts)
        if path in self._dirs or self._room_for(path):
            self._dirs[path] = m.mtime
        else:
            self._undated += 1

    def _write_file(self, tar, m, parts):
        path, fd = self._new_file(parts)
        ok = False
        remaining = m.size
        try:
            with os.fdopen(fd, "wb") as out:
                # tarfile's own reader asks for as much as Python reads by default, 128 KB since 3.14, and a read that
                # hits the damage loses all that it had asked for.
                src = io.BufferedReader(tar.extractfile(m).detach(), _SALVAGE_STEP)
                step = _SALVAGE_STEP if self.keep_partial else _READ_STEP
                while remaining > 0:
                    self.hooks.check()
                    chunk = src.read(min(step, remaining))
                    if not chunk:
                        raise FormatError("The archive ends in the middle of a file.")
                    self._account(len(chunk))
                    out.write(chunk)
                    remaining -= len(chunk)
            ok = True
        finally:
            if not ok:
                self._drop_or_keep_partial(path, m.size - remaining)
        self._finish_file(path, m.mode, m.mtime)

    def _drop_or_keep_partial(self, path: str, got: int):
        """A file that could not be written completely: remove it, or (salvage) keep what was read.

        What is kept always ends in .partial. If it cannot be given that name it is removed, and if
        even that fails the error is raised: no restore is better than an unmarked piece of a file.
        """
        if self.keep_partial and got > 0:
            alt = os.path.join(os.path.dirname(path), _fit_name(os.path.basename(path), ".partial", self.windows))
            if os.path.lexists(alt):
                alt = self._unique(alt)
            try:
                os.rename(path, alt)
                self.partial_files.append(alt)
                self._mark(alt)
                return
            except OSError:
                pass
        try:
            os.remove(path)
        except OSError:
            if self.keep_partial:
                raise

    def _copy_link(self, m, parts):
        """Old archives store a second name for the same file as a hard link: restore it as a copy."""
        tparts = _safe_parts(m.linkname, self.limits, self.windows, fit=True)
        target = os.path.join(self.dest, *tparts) if tparts else None
        try:
            st = os.lstat(target) if target else None
        except OSError:
            st = None
        if st is None or not stat.S_ISREG(st.st_mode):
            self._ignore(m.name, "link to a file that is not in the archive")
            return
        path, fd = self._new_file(parts)
        ok = False
        try:
            with os.fdopen(fd, "wb") as out, open(target, "rb") as src:
                while True:
                    self.hooks.check()
                    chunk = src.read(1 << 20)
                    if not chunk:
                        break
                    self._account(len(chunk))
                    out.write(chunk)
            ok = True
        finally:
            if not ok:
                try:
                    os.remove(path)
                except OSError:
                    pass
        self._finish_file(path, m.mode, m.mtime)

    def _mark(self, path: str):
        if self.zone and not _mark_download(path, self.zone):
            self.unmarked = True

    @staticmethod
    def _set_mtime(path: str, mtime):
        try:
            t = max(0.0, min(float(mtime), 4102444800.0))
            os.utime(path, (t, t))
        except (OSError, OverflowError, ValueError):
            pass

    def _finish_file(self, path: str, mode: int, mtime):
        self.done_files += 1
        self._mark(path)
        try:
            os.chmod(path, 0o600 | (mode & 0o100))   # private, except on Windows; keeps "runnable" for the owner
        except OSError:
            pass
        self._set_mtime(path, mtime)

    # -- main loop
    def _count(self, implied: int = 0):
        """Folders that are only named in a path count too: a few thousand entries can name millions of them."""
        self.implied += implied
        if self.listed + self.implied > self.limits.max_entries:
            raise LimitExceeded(f"The archive has more than {self.limits.max_entries:,} files and folders.")

    def _check_tail(self, rest: bytes):
        """After the last entry there are only the zeros tar completes its last block with. Stops at the first thing
        that is something else, or if there are too many: `rest` is what tarfile had already read of them."""
        seen, rest = 0, rest or self.guard.read(_READ_STEP)
        while rest:
            self.hooks.check()
            seen += len(rest)
            if rest.count(0) != len(rest) or seen > _STREAM_SLACK:
                raise ValueError("Unexpected extra data after the end of the archive inside.")
            rest = self.guard.read(_READ_STEP)

    def _entry(self, tar, m):
        """Restore (or only check) one entry."""
        tar.members.clear()                     # tarfile keeps every entry it has read
        self.hooks.check()
        self.listed += 1
        self._count()
        self.guard.allow(_ENTRY_SLACK)
        if m.size < 0:
            raise FormatError("The archive inside is damaged (an entry with a negative size).")
        if m.issparse():                        # refused before this, unless tarfile changes how it reads them
            raise FormatError(_SPARSE)
        # Where the next one starts: m.size does not always say it, because a record for the whole archive can change
        # that. The stream stops with an error at its limit, so what goes past it can never be there.
        if tar.offset > self.guard.limit:
            raise LimitExceeded("An entry of the archive inside says it is larger than the file's header allows.")
        parts = _safe_parts(m.name, self.limits, self.windows, fit=True)
        if parts is None:
            if m.name not in ("", ".", "./"):
                self._ignore(m.name, "unsafe entry")
            return
        if parts != [p for p in m.name.split("/") if p not in ("", ".")]:
            self.renamed += 1
        if len(parts) > 1:
            self.nested = True
        folder = parts if m.isdir() else parts[:-1]
        entered = _folders_entered(folder, self._at)
        self._count(max(entered - 1, 0) if m.isdir() else entered)      # its own folder is listed already
        self._at = folder
        if len(self.names) < 50 and parts[0] not in self.names:
            self.names.append(parts[0])
        if m.isdir():
            self.folders += 1
            if self.dest:
                self._make_dir(parts, m)
        elif m.isreg():
            if m.size > self.limits.max_file_bytes or self.content + m.size > self.written_cap:
                raise LimitExceeded(f"{quoted(_show(m.name))} is larger than the file's header allows.")
            # A size recorded for the whole archive changes m.size, but not where tarfile looks for the next entry. Then
            # there is not as much data as the size says, and only writing the file would find it out.
            if tar.offset != m.offset_data - (-m.size // tarfile.BLOCKSIZE) * tarfile.BLOCKSIZE:
                raise FormatError("The archive inside is damaged (a file with a size that is not the one of its data).")
            self.files += 1
            self.regular += 1
            self.content += m.size
            if self.dest:
                self._write_file(tar, m, parts)
        elif m.islnk():
            self.links = True
            self.files += 1
            if self.dest:
                self._copy_link(m, parts)
        else:
            self.links = self.links or m.issym()
            self._ignore(m.name, "link or special entry (not restored)")

    def _skip_rest(self, tar):
        """Read what is left of an entry. tarfile does it too, but if the stream ends before, it goes on asking for each
        block of the size the entry says it has: for years, if whoever made it wants."""
        left = tar.offset - tar.fileobj.tell()
        while left > 0:
            data = tar.fileobj.read(min(left, _READ_STEP))
            if not data:
                raise FormatError("The archive inside is damaged (it ends in the middle of an entry).")
            left -= len(data)

    def run(self):
        """Restore (or only check) every entry, up to the end of the stream."""
        tar_cls = _tarinfo_class(self.limits)
        try:
            with tarfile.open(fileobj=self.guard, mode="r|", tarinfo=tar_cls, format=tarfile.PAX_FORMAT,
                              pax_headers=_PaxRecords()) as tar:
                while (m := tar.next()) is not None:
                    self._entry(tar, m)
                    self._skip_rest(tar)
                rest = getattr(tar.fileobj, "buf", b"")
        except (tarfile.TarError, RecursionError, UnicodeError) as e:
            raise FormatError(f"The archive inside is damaged ({e}).") from e
        # folder timestamps last, deepest first, so writing files did not change them
        for path, mtime in reversed(self._dirs.items()):
            self._set_mtime(path, mtime)
        if self._undated:
            self.res.warn(f"There are too many folders inside to keep track of all their dates: {self._undated:,} were "
                          "restored with the date of today. Nothing else is missing.", "inside")
        if self.ignored > 12:
            self.res.warn(f"{self.ignored} entries were not restored in total.", "inside")
        if self.renamed:
            self.res.warn(
                f"{self.renamed} item{'s have names' if self.renamed != 1 else ' has a name'} this system "
                "cannot store (too long, or on Windows characters like : ? * and reserved names such as "
                "AUX); they were renamed or shortened.", "inside")
        self._check_tail(rest)
        if not (self.regular or self.folders):          # a link is only restored as a copy of a file that came before
            raise FormatError("Nothing inside this file can be restored: it holds only links, special files or names "
                              "that are not safe." if self.listed else "There is nothing inside this file.")


def _check_size_match(header: dict, content: int, links: bool, is_tar: bool):
    """The authenticated header records the original size; the decoded data must agree."""
    expected = header["orig_size"]
    ok = content <= expected if (is_tar and links) else content == expected
    if not ok:
        raise ValueError(f"Size mismatch: the file records {size_str(expected)} "
                         f"but {size_str(content)} came out. It may be damaged.")


# -- Encrypt -------------------------------------------------------------------

def _guard_secret_files(src: str, is_dir: bool, opts: EncryptOptions, res: Result):
    """The key file (or password file) in use must not disappear with the original: nothing, not even
    the file being written now, could be opened again."""
    for label, path in (("key file", opts.keyfile), ("password file", opts.password_file)):
        if not path or not _is_inside(path, src):
            continue
        where = "inside the folder being encrypted" if is_dir else "the file being encrypted"
        if opts.after != "keep":
            raise ValueError(f"The {label} in use ({quoted(os.path.basename(path))}) is {where}. Removing the original "
                             f"would remove it too. Move the {label} somewhere else, or keep the original.")
        res.warn(f"The {label} in use is {where}. The encrypted copy of it cannot be opened without it: "
                 f"keep another copy of the {label} somewhere else.", "secret inside")


def encrypt_path(src: str, out_dir: Optional[str], password: str,
                 opts: EncryptOptions, hooks: Optional[Hooks] = None,
                 run: Optional[RunPaths] = None) -> Result:
    """Encrypt one file or folder. Pass the same `run` to every job of a run (see RunPaths).

    Stopping it (hooks.cancel or Ctrl+C) raises Cancelled or KeyboardInterrupt, and leaves nothing behind, as
    long as the encrypted file is not finished; what could not be removed is in hooks.left. After that there is a
    result to report, so it is returned whatever happens: Result.interrupted is True and Result.original says how
    far the removal got. Ctrl+C then also sets hooks.cancel, for the caller to stop its other jobs.
    """
    hooks = hooks or Hooks()
    hooks.start_job()
    hold, kf = HoldInterrupt(hooks), _KeyFile(None)
    try:
        return _encrypt_path(src, out_dir, password, opts, hooks, hold, kf, run)
    except OSError as e:
        t = _translate_oserror(e, hooks)
        if t:
            raise t from e
        raise
    finally:
        kf.clear()
        hold.release()


def _note_trouble(hooks: Hooks, res: Result):
    """The file is finished, but `progress` or `log` failed afterwards."""
    if hooks.trouble:
        res.warn(f"The file is finished. After that, showing or noting down how the job went failed ({hooks.trouble}).",
                 "after the end")


def _encrypt_path(src: str, out_dir: Optional[str], password: str, opts: EncryptOptions, hooks: Hooks,
                  hold: HoldInterrupt, kf: _KeyFile, run: Optional[RunPaths] = None) -> Result:
    """`kf` comes empty. What is read of the key file goes there, and the caller clears it, however this ends."""
    run = run or RunPaths()
    res = Result()
    src = os.path.abspath(src)
    _need_keyfile_name(opts.keyfile)
    _need_source(src)
    is_dir = os.path.isdir(src)
    if not is_dir and not os.path.isfile(src):
        raise ValueError("Only regular files and folders can be encrypted.")
    if not is_dir and read_magic(src) == FORMAT_MAGIC:
        raise AlreadyEncrypted("Already encrypted")
    if opts.after not in ("keep", "trash", "delete", "wipe"):
        raise ValueError(f"Unknown option for the original: {opts.after}")
    if opts.kdf_profile != "auto" and opts.kdf_profile not in KDF_PROFILES:
        raise ValueError(f"Unknown protection level: {opts.kdf_profile}")
    if opts.after == "trash" and not TRASH_AVAILABLE:
        raise ValueError(f"Moving to the {_TRASH_NAME} is not available here ({_TRASH_NEEDS} is missing).")
    _guard_secret_files(src, is_dir, opts, res)
    for p, why in ((src, "it is one of the items of this run"), (opts.keyfile, "it is the key file in use"),
                   (opts.password_file, "it is the password file in use")):
        if p:
            run.add(p, why)

    if opts.keyfile:                                             # fail early, before any work
        read = _read_keyfile(opts.keyfile)
        kf.digest, kf.as_it_is = read.digest, read.as_it_is
        if kf.digest is None:
            raise FormatError(KEYFILE_ALTERED)
        if kf.as_it_is:
            res.warn("Another program, such as an editor, saved this key file again in another form. Its key is still "
                     "the same, but versions of Cryptid before this one only open what is encrypted now with the "
                     "original key file: keep that one.", "key file altered")
    chosen = bool(out_dir)
    out_dir = os.path.abspath(out_dir or os.path.dirname(src))   # created only once there is something to write
    run.use_folder(out_dir, renew=not chosen)                    # next to the original: each one has its own
    run.check_folder(out_dir)
    removing = opts.after != "keep"
    if removing and is_dir and _is_inside(out_dir, src):
        raise ValueError("The destination is inside the folder being encrypted. Removing the original "
                         "would remove the encrypted file too. Choose another destination.")
    ext = clean_extension(opts.extension)
    out_name = os.path.basename(src) + "." + ext
    if opts.hide_name:
        # Nothing about the original shows in the name; the real name travels inside (see below).
        out_name = secrets.token_hex(8) + "." + ext
    if opts.overwrite == "skip" and os.path.lexists(os.path.join(out_dir, out_name)):
        raise Skipped(f"{quoted(_show(out_name))} already exists")
    shorten = "encrypted file", "Give the original a shorter name, use the option that hides it"
    _check_name(out_dir, out_name, *shorten)

    hooks.progress(0.0, "Reading", force=True)
    skipped: List[str] = []
    entries, source_ids = None, []      # the second: which item was read, see Result.source_id
    if is_dir:
        snapshot: list = []
        source_ids.append(_item_id(src))
        entries = _scan_dir(src, skipped, snapshot, strict=removing)
        orig_size = sum(e[2] for e in entries)
    else:
        st0 = os.stat(src)
        orig_size = st0.st_size
        snapshot = _identity(st0, strict=removing)
        if opts.hide_name or _looks_like_tar(src):
            # Wrapped in a one-entry archive: that is where the name (and date) of a file with a
            # hidden name is kept, and what keeps a real .tar restorable as a file.
            real = os.path.realpath(src)
            entries = [(real, os.path.basename(src), orig_size, "file", st0.st_mtime_ns)]
    tarred = entries is not None
    _preflight(entries, orig_size, Limits(max_entries=MAX_LISTED))
    for s in skipped[:10]:
        res.warn(f"Not included (link or special file): {quoted(s)}", "left out")
    if len(skipped) > 10:
        res.warn(f"...and {len(skipped) - 10} more links or special files not included.", "left out")

    compression = opts.compression or next((lv.compression for lv in LEVELS if lv.value == opts.kdf_profile), "auto")
    codec = _pick_codec(compression, is_dir, src)
    level = 3 if compression == "fast" else 10

    if opts.kdf_profile == "auto":
        hooks.progress(0.0, "Tuning key settings", force=True)
        params = autotune_argon2(hooks)
    else:
        params = dict(KDF_PROFILES[opts.kdf_profile])
    chunk_size = CHUNK_SIZE_SMALL if opts.kdf_profile == "light" else CHUNK_SIZE

    verify = opts.verify or removing
    enc_hi = 0.85 if verify else 1.0

    hooks.check()
    hooks.progress(0.0, "Deriving key", force=True)
    salt, nonce_prefix = os.urandom(16), os.urandom(NONCE_PREFIX_LEN)
    try:
        key = derive_key(password, salt, keyfile_key=kf.digest, **params)
    except NotEnoughMemory:
        need = params["memory_cost"] // 1024
        lower = " or ".join(f"{lv.title} ({lv.memory_mb} MB)" for lv in reversed(LEVELS) if lv.memory_mb < need)
        raise NotEnoughMemory(f"Not enough free memory: this protection level needs {need} MB. Close other programs"
                              + (f", or choose a lower level: {lower}." if lower else " and try again.")) from None
    kf.clear()
    header = _build_header(codec, chunk_size, salt, nonce_prefix, orig_size, **params,
                           kdf_id=KDF_ARGON2ID_KEYFILE if opts.keyfile else KDF_ARGON2ID)
    aad_base = _aad_base(header)
    aesgcm = AESGCM(bytes(key))
    _zero(key)
    del key

    tmp_path = sealed = None
    raw_src = comp_src = None
    tar_thread = None
    tar_errors: list = []
    changed_files: List[str] = []
    counter = 0
    try:
        if tarred:
            raw_src, tar_thread, tar_errors = _tar_stream(entries, hooks, changed_files,
                                                          None if is_dir else source_ids)
            limit = None
        else:
            raw_src = open(src, "rb")
            source_ids.append(_item_id(raw_src.fileno()))
            limit = orig_size
        digest = hashlib.sha256()
        counting = _CountingReader(
            raw_src, hooks,
            lambda n: hooks.progress(enc_hi * min(n / max(orig_size, 1), 1.0), "Encrypting"),
            limit=limit, digest=digest)
        comp_src = _make_compress_stream(counting, codec, chunk_size, level)

        run.look_around(out_dir)
        hold.start()                    # a Ctrl+C right here would take with it the news of what has to be removed
        run.make_folder(out_dir)
        _check_name(out_dir, out_name, *shorten)
        fd, tmp_path = _make_temp(out_dir)
        with os.fdopen(fd, "wb") as fout:
            hold.release()
            fout.write(header)
            while True:
                plaintext = comp_src.read(chunk_size)
                if not plaintext or tar_errors:
                    break
                ct = aesgcm.encrypt(_chunk_nonce(nonce_prefix, counter), plaintext,
                                    _chunk_aad(aad_base, counter))
                fout.write(struct.pack("<I", len(ct)))
                fout.write(ct)
                counter += 1
            hooks.check()
            if tar_errors:
                raise RuntimeError(str(tar_errors[0]))
            if not tarred and counting.count != orig_size:
                raise RuntimeError("The file became smaller while it was being read. Try again.")
            term = aesgcm.encrypt(_chunk_nonce(nonce_prefix, TERMINAL_COUNTER),
                                  struct.pack("<Q", counter),
                                  _chunk_aad(aad_base, TERMINAL_COUNTER))
            fout.write(struct.pack("<I", len(term)))
            fout.write(term)
            fout.flush()
            os.fsync(fout.fileno())
        if not removing and not changed_files and not _source_unchanged(src, is_dir, snapshot, False, tmp_path):
            what = "Something in this folder" if is_dir else "This file"
            res.warn(f"{what} changed while it was being read, so the encrypted copy may be inconsistent, or lack what "
                     "is new. Run it again once nothing is writing there.", "changed")

        if is_dir:
            source_ids.append(_item_id(src))
        if len(set(source_ids)) == 1:   # a folder is looked at before and after: another one can have taken its place
            res.source_id = source_ids[0]

        again: List[AESGCM] = []

        def key_again(raw_header):
            if not again:               # once is enough for all the checks of an item: it takes as long as opening it
                hooks.check()
                hooks.progress(enc_hi, "Verifying", force=True)
                again.append(_key_again(raw_header, password, opts.keyfile))
            return again[0]

        def check(path):
            _roundtrip_check(path, header, aesgcm, counting.count, digest.digest(),
                             hooks, enc_hi, 1.0, tarred=tarred, key_again=key_again if removing else None)
        if verify:
            sealed = _check_and_seal(tmp_path, check)
        hooks.check()
        run.check_folder(out_dir)
        hold.start()                    # from here on there is a finished file to report
        out_path = _publish_file(tmp_path, out_dir, out_name, opts.overwrite, src, run, res, removing=removing)
        tmp_path = None
        hooks.finished = True
    finally:
        try:
            hold.start()
        finally:                        # a second Ctrl+C can come before that has begun
            for s in (comp_src, raw_src):
                try:
                    if s is not None:
                        s.close()
                except Exception:
                    pass
            if tar_thread is not None:
                tar_thread.join(timeout=5)
            if tmp_path is not None:
                _clean_up(tmp_path, out_dir, run, hooks)

    # There is a finished file: whatever fails from here on is a warning about it.
    res.output = out_path
    res.in_size = orig_size
    try:
        res.out_size = os.path.getsize(out_path)
    except OSError as e:
        res.warn(f"The encrypted file was finished, but then it could not be read ({_why(e)}). Check that it is still "
                 f"there: {quoted(out_path)}", "after the end")
    if changed_files:
        res.warn(f"{len(changed_files)} file(s) changed while being read; the encrypted copy "
                 "may be inconsistent. Run it again once nothing is writing to them.", "changed")
    try:
        proven = _seal_published(out_path, sealed, check) if removing else None
        _dispose_original(src, is_dir, opts.after, snapshot, bool(changed_files), skipped, proven, res, hooks)
    except Exception as e:  # noqa: BLE001
        # Nobody knows how far it got, so what counts is what is there.
        res.original = "kept" if not removing or _still_whole(src, is_dir, snapshot) else "unknown"
        res.warn(f"The encrypted file is finished, but removing the original ended with an error ({_why(e)}). Check "
                 f"what is left of it: {quoted(src)}", "after the end")
    res.warnings += run.take_notes()
    hooks.progress(1.0, "Done", force=True)
    res.interrupted = hooks.cancel.is_set()
    _note_trouble(hooks, res)
    return res


# -- Decrypt -------------------------------------------------------------------

def _plain_name(name: str, known_ext) -> str:
    """Name of a decrypted single file: drop the extension if it is one we know, else add .dec."""
    low = name.lower()
    for ext in known_ext:
        suffix = "." + ext.lower().lstrip(".")
        if len(name) > len(suffix) and low.endswith(suffix):
            return name[:-len(suffix)]
    return name + ".dec"


def _weak_kdf_warning(header: dict, res: Result):
    if header["time_cost"] < KDF_MIN_TIME_COST or header["memory_cost"] < KDF_MIN_MEMORY_COST:
        res.warn("This file was protected with weak key settings. Consider re-encrypting it.", "weak key")


def decrypt_path(src: str, out_dir: Optional[str], password: str,
                 overwrite: str = "rename", hooks: Optional[Hooks] = None,
                 known_ext=(DEFAULT_EXTENSION,), limits: Optional[Limits] = None,
                 keyfile: Optional[str] = None, salvage: bool = False,
                 run: Optional[RunPaths] = None) -> Result:
    """Restore an encrypted file. Nothing is published unless every block and the end marker check out.
    Pass the same `run` to every job of a run (see RunPaths).

    salvage=True is for a file that is damaged (a bad sector, an interrupted download): instead of
    restoring nothing, it keeps what could be read and authenticated before the damage, clearly
    marked: a folder gets " (incomplete)" added to its name, and a file that is not known to be
    whole ends in ".partial". Result.partial is then True, and the result is saved under a new
    name whatever `overwrite` says. Every byte kept still passed its integrity check and the
    password must be right; what cannot be vouched for is only that nothing is missing.
    Nothing is recovered if the damage is in the first block (that is indistinguishable from a
    wrong password), and a file of less than 512 bytes is all or nothing.

    Stopping it works as in encrypt_path: once there is something restored to report, it is returned.
    """
    hooks = hooks or Hooks()
    hooks.start_job()
    hold = HoldInterrupt(hooks)
    try:
        return _decrypt_path(src, out_dir, password, overwrite, hooks, known_ext, limits or Limits(),
                             hold, keyfile, salvage, run)
    except OSError as e:
        t = _translate_oserror(e, hooks)
        if t:
            raise t from e
        raise
    finally:
        hold.release()


def _mark_incomplete(tmp_dir: str):
    """Rename what a salvage produced so that every top-level item says it is not the whole thing:
    folders get " (incomplete)", files end in ".partial"."""
    for entry in sorted(os.listdir(tmp_dir)):
        item = os.path.join(tmp_dir, entry)
        if os.path.isdir(item) and not is_link(item):
            marked = _fit_name(entry, " (incomplete)")
        elif entry.endswith(".partial"):
            continue
        else:
            marked = _fit_name(entry, ".partial")
        target = os.path.join(tmp_dir, marked)
        if os.path.lexists(target):
            target = _Extractor._unique(target)
        os.rename(item, target)


def _damage_text(e: Exception, pl: "_Payload", total: int) -> str:
    why = "a block failed its integrity check" if isinstance(e, InvalidTag) else str(e).rstrip(".")
    where = min(100, int(100 * (HEADER_SIZE + pl.reader._consumed) / max(total, 1)))
    return f"{why} (about {where}% into the file)"


def _decrypt_path(src, out_dir, password, overwrite, hooks, known_ext, limits, hold, keyfile=None,
                  salvage=False, run=None) -> Result:
    run = run or RunPaths()
    res = Result()
    src = os.path.abspath(src)
    _need_keyfile_name(keyfile)
    _need_source(src, file_only=True)
    for p, why in ((src, "it is one of the items of this run"), (keyfile, "it is the key file in use")):
        if p:
            run.add(p, why)
    chosen = bool(out_dir)
    out_dir = os.path.abspath(out_dir or os.path.dirname(src))   # created only once there is something to write
    run.use_folder(out_dir, renew=not chosen)
    run.check_folder(out_dir)
    total = max(os.path.getsize(src), 1)
    res.in_size = total

    hooks.progress(0.0, "Reading", force=True)
    tmp_file = tmp_dir = kf = None
    damage: Optional[Exception] = None
    zone, unmarked = _download_zone(src), False
    try:
        with open(src, "rb") as fin:
            raw_header = fin.read(HEADER_SIZE)
            header = _parse_header(raw_header)
            _weak_kdf_warning(header, res)
            kf = _keyfile_for(header, keyfile, res)
            run.look_around(out_dir)        # before the next line: a disk can be full because of what was left there
            _check_free_space(out_dir, header["orig_size"], limits)

            plain = _plain_name(os.path.basename(src), known_ext)

            pl = _open_payload(fin, raw_header, header, hooks, limits, total, "Decrypting", password, kf, res)
            try:
                is_tar = pl.is_tar
                if is_tar:
                    hold.start()            # as in _encrypt_path
                    run.make_folder(out_dir)
                    tmp_dir = _make_temp_dir(out_dir)
                    hold.release()
                    ex = _Extractor(tmp_dir, pl.guard, hooks, limits, res,
                                    written_cap=header["orig_size"] + _STREAM_SLACK, keep_partial=salvage,
                                    zone=zone)
                    try:
                        ex.run()
                        pl.finish()
                        _check_size_match(header, ex.content, ex.links, True)
                    except LimitExceeded:
                        raise
                    except (InvalidTag, ValueError) as e:
                        if not salvage or not (ex.done_files or ex.partial_files):
                            raise
                        damage = e
                        note = f"{ex.done_files} complete file{'s' if ex.done_files != 1 else ''}"
                        if ex.partial_files:
                            note += f" and the start of {len(ex.partial_files)} more (.partial)"
                        res.warn(f"Damaged: {_damage_text(e, pl, total)}. Recovered {note}; "
                                 "anything stored after the damage is missing.", "damaged")
                    res.out_size = ex.written
                    res.names = list(ex.names)
                    res.files = ex.done_files
                    unmarked = ex.unmarked
                else:
                    if overwrite == "skip" and os.path.lexists(os.path.join(out_dir, plain)):
                        raise Skipped(f"{quoted(_show(plain))} already exists")
                    shorten = "restored file", "Give the encrypted file a shorter name"
                    _check_name(out_dir, plain, *shorten)
                    hold.start()
                    run.make_folder(out_dir)
                    _check_name(out_dir, plain, *shorten)
                    fd, tmp_file = _make_temp(out_dir)
                    written = 0
                    step = _SALVAGE_STEP if salvage else _READ_STEP
                    with os.fdopen(fd, "wb") as fout:
                        hold.release()
                        try:
                            while True:
                                hooks.check()
                                chunk = pl.guard.read(step)
                                if not chunk:
                                    break
                                fout.write(chunk)
                                written += len(chunk)
                            pl.finish()
                            _check_size_match(header, pl.guard.count, False, False)
                        except LimitExceeded:
                            raise
                        except (InvalidTag, ValueError) as e:
                            if not salvage or not written:
                                raise
                            damage = e
                            res.warn(
                                f"Damaged: {_damage_text(e, pl, total)}. Recovered the first {size_str(written)} "
                                f"of {size_str(header['orig_size'])}; the rest is missing.", "damaged")
                        fout.flush()
                        os.fsync(fout.fileno())
                    unmarked = zone > 0 and not _mark_download(tmp_file, zone)
                    res.out_size = written
            finally:
                pl.close()

        if unmarked:
            res.warn("This encrypted file came from the Internet, but what was restored could not be marked as such "
                     "(some drives cannot keep that mark). Windows will not warn when it is opened: be careful with it "
                     "if you do not know who sent it.", "not marked")
        hooks.check()
        res.partial = damage is not None
        if res.partial:
            overwrite = "rename"     # a partial result never replaces anything, and is never skipped
        run.check_folder(out_dir)
        hold.start()                 # from here on there is something restored to report
        if is_tar:
            if res.partial:          # make it impossible to mistake for a complete restore
                _mark_incomplete(tmp_dir)
            res.output = _publish_tree(tmp_dir, out_dir, _fit_name(plain, " (incomplete)") if res.partial else plain,
                                       overwrite, src, run, res)
            hooks.finished = True
            shutil.rmtree(tmp_dir, ignore_errors=True)
            if os.path.lexists(tmp_dir):
                res.warn(f"A temporary folder could not be removed: {quoted(tmp_dir)}. You can delete it: what was "
                         f"restored is in {quoted(res.output)}", "leftover")
            tmp_dir = None
        else:
            res.output = _publish_file(tmp_file, out_dir,
                                       _fit_name(plain, ".partial") if res.partial else plain, overwrite,
                                       src, run, res, restoring=True)
            tmp_file = None
            hooks.finished = True
    finally:
        try:
            hold.start()
        finally:                        # as in _encrypt_path
            for tmp in (tmp_file, tmp_dir):
                if tmp:
                    _clean_up(tmp, out_dir, run, hooks)
            if kf is not None:
                kf.clear()

    res.warnings += run.take_notes()
    hooks.progress(1.0, "Done", force=True)
    _note_trouble(hooks, res)
    return res


# -- Verify (nothing is written) -----------------------------------------------

def verify_path(src: str, password: str, hooks: Optional[Hooks] = None,
                limits: Optional[Limits] = None, keyfile: Optional[str] = None) -> Result:
    """Fully check an .enc file without writing anything to disk.

    Checks, in order: header sanity, password, authentication of every chunk,
    the authenticated chunk count (truncation / splicing), that the compressed
    stream decodes completely within the limits, that the archive inside parses,
    and that the decoded size matches the size recorded in the (authenticated) header.
    """
    hooks = hooks or Hooks()
    hooks.start_job()
    limits = limits or Limits()
    res = Result()
    src = os.path.abspath(src)
    _need_keyfile_name(keyfile)
    _need_source(src, file_only=True)
    total = max(os.path.getsize(src), 1)
    res.in_size = total

    hooks.progress(0.0, "Reading", force=True)
    with open(src, "rb") as fin:
        raw_header = fin.read(HEADER_SIZE)
        header = _parse_header(raw_header)
        _weak_kdf_warning(header, res)
        kf = _keyfile_for(header, keyfile, res)
        pl = _open_payload(fin, raw_header, header, hooks, limits, total, "Verifying", password, kf, res)
        try:
            if pl.is_tar:
                ex = _Extractor(None, pl.guard, hooks, limits, res,
                                written_cap=header["orig_size"] + _STREAM_SLACK)
                ex.run()
                pl.finish()
                _check_size_match(header, ex.content, ex.links, True)
                res.files, res.folders = ex.files, ex.folders
                res.names = list(ex.names)
                res.is_folder = ex.nested or ex.folders > 0
                res.out_size = ex.content
                if ex.ignored:
                    res.warn(f"{ex.ignored} entr{'y' if ex.ignored == 1 else 'ies'} "
                             "would be ignored when decrypting.", "inside")
            else:
                pl.drain()
                pl.finish()
                _check_size_match(header, pl.guard.count, False, False)
                res.out_size = pl.guard.count
        finally:
            pl.close()
    hooks.progress(1.0, "Done", force=True)
    return res
