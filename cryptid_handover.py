"""
cryptid_handover.py - one window for several launches.

With several files selected, File Explorer starts one Cryptid for each, all at almost the same time. Each of them
offers its paths to the windows that are open. If one takes them, the new process ends; if not, it opens a window.

  * An open window has a place: a numbered file that it keeps locked. The system lets go of the lock when the process
    ends, however it ends, so a locked place is an open window and nothing has to be cleaned up after a crash.
  * That file says the name of the window's channel, which is random and new each time. A channel is a named pipe on
    Windows and a socket on Linux.
  * Whoever looks at the places, and takes one, does it alone (see _Gate). So the second process of a selection always
    sees the window that the first one is opening, and waits for it instead of opening another.
  * The window is asked first, only with the mode. It gets the paths if it says yes, and answers again when it has
    them. A process that gets no answer in time goes on to the next window or opens its own, and a window that wakes up
    too late does not take what is somewhere else by then.

Who can use it: only the same account (the folder of the places is private, and so is the channel), and never from
another computer. The session of Windows, or the screen on Linux, is only part of the names of the files: it is there to
find the windows that can be seen, and it stops nobody. A Cryptid run as administrator stays out of it (see _elevation).
What arrives is not trusted, not even then: it has a limit, and it can only be a mode and absolute paths, which the
window treats like files that were dropped on it. There is no way to ask for anything else.

Nothing here is needed to work with Cryptid: if any of it fails, each launch opens a window of its own.
"""

from __future__ import annotations

import ctypes
import hashlib
import json
import os
import re
import secrets
import stat
import sys
import time
from ctypes import wintypes

from PySide6.QtCore import QObject, QStandardPaths, QTimer
try:
    from PySide6.QtNetwork import QLocalServer, QLocalSocket
except ImportError:             # Cryptid only needs it for this
    QLocalServer = None

WINDOWS = sys.platform.startswith("win")
if WINDOWS:
    import msvcrt
else:
    import fcntl

MODES = ("encrypt", "decrypt")
PLACES = 16                     # windows that can be offered something; any after that works on its own
ANSWER = 2.0                    # seconds an open window has to answer: it needs thousandths, unless it hangs
STARTING = 15.0                 # and one that is still opening, counted from when it began. Alone it takes less than
                                # one, but it shares the processors with the others: 11, with 60 launches and only two
DELIVERY = 6.0                  # and to say that it has the paths: it can have said yes to many, and adds one at a time
IN_TIME = 5.0                   # it takes them up to this long after its yes; clearly less than DELIVERY, see _Visit
LONGEST = 20.0                  # after this long offering, a window of its own
GATE = 2.0                      # the most to wait for the others that are looking at the places
WAITING = 128                   # how many processes can be at the door of a window that is still opening
VISITS, VISIT = 256, 10.0       # how many it attends at once, those and the ones behind them, and for how long each

MAX_HELLO = 200                 # bytes of the first message
MAX_MESSAGE = 1 << 20           # and of the one with the paths. A command line on Windows has 32767 characters
MAX_PATHS = 5000
MAX_PATH_LEN = 32767
YES, NO = b"yes\n", b"no\n"

_LOCKED = 1 << 16               # the byte that is locked: on Windows nobody else can read it, so not one with text
_PLACE = re.compile(rb"([0-9a-f]{32}) ([0-9]{1,15})( open)?")       # what the file of a place says
_ERROR_PIPE_LOCAL = 229
_TOKEN_QUERY, _TOKEN_ELEVATION_TYPE, _ELEVATION_FULL = 8, 18, 2


# -- The places ----------------------------------------------------------------

def folder() -> str:
    """Where the places are: a folder that no other account can change. Fails if it is not like that."""
    kind = QStandardPaths.StandardLocation
    base = QStandardPaths.writableLocation(kind.GenericDataLocation if WINDOWS else kind.RuntimeLocation)
    if not base:
        raise OSError("there is no folder for it")
    path = os.path.join(base, "Cryptid" if WINDOWS else "cryptid")
    # On Windows it is inside the profile of the person, which is private already. There, recent versions of Python turn
    # 0o700 into permissions of its own, instead of the ones of the profile.
    os.makedirs(path, mode=0o777 if WINDOWS else 0o700, exist_ok=True)
    if not WINDOWS:
        st = os.lstat(path)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077:
            raise OSError("its folder is not private")
    return path


def _screen() -> str:
    """The same account can have two sessions open, and a window in the other one would not be seen."""
    if WINDOWS:
        number = wintypes.DWORD()
        ctypes.windll.kernel32.ProcessIdToSessionId(os.getpid(), ctypes.byref(number))
        return str(number.value)
    names = "\n".join(os.environ.get(name, "") for name in ("WAYLAND_DISPLAY", "DISPLAY"))
    return hashlib.sha256(os.fsencode(names)).hexdigest()[:8]


def _elevation() -> int:
    """The kind of rights this process has, on Windows. _ELEVATION_FULL: as administrator, in an account whose programs
    normally run without that. Those must not tell this one what to open, nor get what it was given. With UAC turned off
    all have the same rights, and it is another kind. Fails if it cannot be known."""
    kernel32, advapi32 = (ctypes.WinDLL(name, use_last_error=True) for name in ("kernel32", "advapi32"))
    kernel32.GetCurrentProcess.argtypes, kernel32.GetCurrentProcess.restype = [], wintypes.HANDLE
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    advapi32.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
    advapi32.GetTokenInformation.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD,
                                             ctypes.POINTER(wintypes.DWORD)]
    token, kind, size = wintypes.HANDLE(), wintypes.DWORD(), wintypes.DWORD()
    if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), _TOKEN_QUERY, ctypes.byref(token)):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        if not advapi32.GetTokenInformation(token, _TOKEN_ELEVATION_TYPE, ctypes.byref(kind), ctypes.sizeof(kind),
                                            ctypes.byref(size)):
            raise ctypes.WinError(ctypes.get_last_error())
    finally:
        kernel32.CloseHandle(token)
    return kind.value


def _address(where: str, channel: str) -> str:
    return f"cryptid-{channel}" if WINDOWS else os.path.join(where, channel)


class _LockedFile:
    """A file that one process at a time can keep locked."""

    def __init__(self, path: str):
        self.fd = os.open(path, os.O_RDWR | os.O_CREAT | getattr(os, "O_BINARY", 0), 0o600)

    def lock(self) -> bool:
        try:
            if WINDOWS:
                os.lseek(self.fd, _LOCKED, os.SEEK_SET)
                msvcrt.locking(self.fd, msvcrt.LK_NBLCK, 1)
            else:
                fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            return False
        return True

    def close(self):
        if self.fd < 0:
            return
        if WINDOWS:             # closing it is enough, but then Windows can take a moment
            try:
                os.lseek(self.fd, _LOCKED, os.SEEK_SET)
                msvcrt.locking(self.fd, msvcrt.LK_UNLCK, 1)
            except OSError:     # it was not the one who had it
                pass
        os.close(self.fd)
        self.fd = -1

    def write(self, channel: str):
        os.lseek(self.fd, 0, os.SEEK_SET)
        os.ftruncate(self.fd, 0)
        os.write(self.fd, f"{channel} {int(time.time() * 1000)}".encode("ascii"))

    def write_open(self):
        """Added at the end, so whoever is reading it meanwhile still finds the rest."""
        try:
            os.lseek(self.fd, 0, os.SEEK_END)
            os.write(self.fd, b" open")
        except OSError:         # a full disk: then the others only wait longer if it hangs
            pass

    def read(self) -> tuple:
        """(when that window began to open, its channel, whether it is open by now). No channel if it is not clear."""
        os.lseek(self.fd, 0, os.SEEK_SET)
        said = _PLACE.fullmatch(os.read(self.fd, 200))
        return (int(said[2]) / 1000, said[1].decode("ascii"), bool(said[3])) if said else (0.0, "", False)


class _Gate:
    """One process at a time looks at the places. If another one hangs inside, the wait ends and this one goes on: the
    worst that can happen then is a second window."""

    def __init__(self, path: str):
        self.path = path

    def __enter__(self):
        self.file = _LockedFile(self.path)
        end = time.monotonic() + GATE
        while not self.file.lock() and time.monotonic() < end:
            time.sleep(0.01)

    def __exit__(self, *_):
        self.file.close()


def _look(where: str, screen: str) -> tuple:
    """([what the file of each open window says], the first free place, already locked, or None)."""
    windows, free = [], None
    for n in range(1, PLACES + 1):
        path = os.path.join(where, f"window-{screen}-{n}")
        new = not os.path.exists(path)          # they are made in order and never removed: there are no more
        if new and free is not None:
            break
        place = _LockedFile(path)
        if place.lock():
            if free is None:
                free = place
                if new:
                    break
                continue
        else:
            said = place.read()
            if said[1]:
                windows.append(said)
        place.close()
    return windows, free


# -- The process that has just started -----------------------------------------

def arrive(mode: str = "", paths=()) -> tuple:
    """What every launch does before it opens a window. (True, None): an open one took the paths, and there is nothing
    left to do. (False, place): open one here, and `place.serve` it, so that the next launches can give it theirs. The
    place is None if that cannot be: the window works the same without it."""
    try:
        if QLocalServer is None or WINDOWS and _elevation() == _ELEVATION_FULL:
            return False, None
        where, screen = folder(), _screen()
        message = _message(mode, paths) if paths else None
        hello = json.dumps({"cryptid": 1, "mode": mode}).encode("ascii") + b"\n"
        gate, refused = _Gate(os.path.join(where, f"gate-{screen}")), set()
        patience, end = ANSWER, time.monotonic() + LONGEST
        while True:
            with gate:
                windows, free = _look(where, screen)
                # The newest first: if a busy window ends its job in the middle of a selection, the rest of the files
                # still go with the first ones, to the window that was opened for them.
                left = [w for w in sorted(windows, reverse=True) if w[1] not in refused]
                if message is None or not left or time.monotonic() > end:
                    return False, _open_place(where, free)
                if free is not None:
                    free.close()
            began, channel, is_open = left[0]
            opening = 0 if is_open else time.monotonic() + min(STARTING, began + STARTING - time.time())
            answer = _offer(_address(where, channel), hello, message, patience, opening)
            if answer == YES:
                return True, None
            refused.add(channel)
            if answer != NO:            # silence: several hung windows must not add up to a long wait
                patience /= 2
    except Exception:  # noqa: BLE001   # whatever it is, it is no reason not to open the window
        return False, None


def _message(mode: str, paths) -> bytes | None:
    """The paths as they travel, or None if they are not something a window would take."""
    if mode not in MODES or len(paths) > MAX_PATHS or not all(_good_path(p) for p in paths):
        return None
    message = json.dumps({"paths": list(paths)}).encode("ascii") + b"\n"
    return message if len(message) < MAX_MESSAGE else None


def _good_path(path) -> bool:
    return isinstance(path, str) and 0 < len(path) <= MAX_PATH_LEN and "\0" not in path and os.path.isabs(path)


def _offer(address: str, hello: bytes, message: bytes, patience: float, opening: float) -> bytes:
    """YES, NO or, if there was no answer in time, b"". `opening`: until when the window can still be opening. Until then
    it attends nobody, so it is no bad sign that there is no answer, nor that there is no room to wait for it."""
    def at_least(seconds: float) -> float:
        return max(seconds, opening - time.monotonic())
    # If the window is gone, both of these end at once. Without the first, Qt would wait five seconds for some room.
    if WINDOWS and not ctypes.windll.kernel32.WaitNamedPipeW("\\\\.\\pipe\\" + address, int(at_least(0.2) * 1000)):
        return b""
    sock = QLocalSocket()
    sock.connectToServer(address)
    if not sock.waitForConnected(int(at_least(0.5) * 1000)):
        return b""
    sock.write(hello)
    answer = _answer(sock, at_least(patience))
    if answer == YES:
        _let_it_come_forward(sock)
        sock.write(message)
        answer = _answer(sock, DELIVERY)
    sock.abort()
    return answer


def _answer(sock: QLocalSocket, seconds: float) -> bytes:
    end = time.monotonic() + seconds
    while not sock.canReadLine():
        left = end - time.monotonic()
        if left <= 0 or sock.bytesAvailable() > len(YES) or not sock.waitForReadyRead(int(left * 1000) + 1):
            return b""
    return bytes(sock.readLine(len(YES) + 1))


def _let_it_come_forward(sock: QLocalSocket):
    """Windows only lets a window come to the front if the program the person has just used allows it: that is this one.
    Without it, the button of the window flashes in the taskbar."""
    if WINDOWS:
        pid = wintypes.DWORD()
        if ctypes.windll.kernel32.GetNamedPipeServerProcessId(wintypes.HANDLE(int(sock.socketDescriptor())),
                                                              ctypes.byref(pid)):
            ctypes.windll.user32.AllowSetForegroundWindow(pid)


# -- The window that is open ---------------------------------------------------

def _open_place(where: str, free: _LockedFile | None) -> Place | None:
    """Starts to listen in a free place. From here on others can find it: they wait until it is served."""
    if free is None:
        return None
    try:
        if not WINDOWS:         # after a crash its socket is still there
            old = free.read()[1]
            if old:
                QLocalServer.removeServer(_address(where, old))
        channel, server = secrets.token_hex(16), QLocalServer()
        server.setSocketOptions(QLocalServer.SocketOption.UserAccessOption)
        server.setListenBacklogSize(WAITING)
        if server.listen(_address(where, channel)):
            free.write(channel)
            return Place(free, server)
    except Exception:  # noqa: BLE001
        pass
    free.close()
    return None


class Place(QObject):
    """The place of the window of this process. It holds the lock for as long as it lives."""

    def __init__(self, file: _LockedFile, server: QLocalServer):
        super().__init__()
        self.file, self.server, self.window = file, server, None
        server.setParent(self)

    def serve(self, window):
        """`window` has can_take(mode), which says whether it could take something now, and take(mode, paths)."""
        self.window = window
        self.server.newConnection.connect(self._meet)
        self._meet()            # those that came while it was opening
        self.file.write_open()

    def _meet(self):
        while (sock := self.server.nextPendingConnection()) is not None:
            if len(self.findChildren(_Visit)) < VISITS and _from_this_computer(sock):
                _Visit(self, sock)
            else:
                sock.abort()
                sock.deleteLater()

    def close(self):
        """First the file, so that nobody else comes here, and it does not say when this window was open. The channel is
        the last: from then on, its name is free for anybody."""
        try:
            os.ftruncate(self.file.fd, 0)
        except OSError:         # then it stays as after a crash, and the next one to take the place writes over it
            pass
        self.file.close()
        self.server.close()


def _from_this_computer(sock: QLocalSocket) -> bool:
    """Other computers can open the named pipes of Windows. Qt refuses them too, but not in every version."""
    if not WINDOWS:
        return True
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    name = ctypes.create_unicode_buffer(256)
    found = kernel32.GetNamedPipeClientComputerNameW(wintypes.HANDLE(int(sock.socketDescriptor())), name,
                                                     ctypes.sizeof(name))
    return not found and ctypes.get_last_error() == _ERROR_PIPE_LOCAL


class _Visit(QObject):
    """One process that offers its paths: first the mode, then the paths. Anything else ends it."""

    def __init__(self, place: Place, sock: QLocalSocket):
        super().__init__(place)
        self.window, self.sock, self.mode, self.agreed = place.window, sock, "", 0.0
        sock.setParent(self)
        sock.setReadBufferSize(MAX_HELLO)
        sock.readyRead.connect(self._read)
        sock.disconnected.connect(self.deleteLater)
        QTimer.singleShot(int(VISIT * 1000), self, self._end)
        self._read()            # it may have written before anybody listened

    def _end(self):
        self.sock.abort()
        self.deleteLater()

    def _say(self, answer: bytes):
        """The other one ends the visit once it has read it: if this side did, the answer could be lost."""
        self.sock.write(answer)
        self.sock.flush()

    def _read(self):
        limit = MAX_MESSAGE if self.mode else MAX_HELLO
        if not self.sock.canReadLine():
            if self.sock.bytesAvailable() >= limit:
                self._end()
            return
        try:
            said = json.loads(bytes(self.sock.readLine(limit + 1)))
        except (ValueError, RecursionError):
            said = None
        if not self.mode:
            mode = _mode_in(said)
            if not mode:
                self._end()
            elif self.window.can_take(mode):
                self.mode, self.agreed = mode, time.monotonic()
                self.sock.setReadBufferSize(MAX_MESSAGE)
                self._say(YES)
            else:
                self._say(NO)
            return
        paths, mode, self.mode = _paths_in(said), self.mode, ""         # each yes is for one message
        if not paths:
            self._end()
        # The other one waits for DELIVERY seconds. If this window was hung for that long, the paths are in another one
        # by now. And between the two messages it can have started a job, or taken something in the other mode.
        elif time.monotonic() - self.agreed > IN_TIME or not self.window.can_take(mode):
            self._say(NO)
        else:
            self._say(YES)      # first: looking at the files can take long, and nobody has to wait for that
            self.window.take(mode, paths)


def _mode_in(said) -> str:
    if isinstance(said, dict) and set(said) == {"cryptid", "mode"} and said["cryptid"] == 1 and said["mode"] in MODES:
        return said["mode"]
    return ""


def _paths_in(said) -> list:
    if not isinstance(said, dict) or set(said) != {"paths"} or not isinstance(said["paths"], list):
        return []
    paths = said["paths"]
    return paths if len(paths) <= MAX_PATHS and all(_good_path(p) for p in paths) else []
