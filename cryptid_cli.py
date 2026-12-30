"""
Cryptid from the command line: the same engine and the same files as the app, without a window.
For scripts, scheduled backups and machines without a desktop. Needs no PySide6, except on Windows for
the Recycle Bin: "--after trash" and "--if-exists overwrite".

    python cryptid_cli.py encrypt  Documents photo.jpg -o /mnt/cloud --hide-names
    python cryptid_cli.py verify   /mnt/cloud
    python cryptid_cli.py decrypt  /mnt/cloud/3f9c1a7be2d04c55.enc -o restored
    python cryptid_cli.py genpass
    python cryptid_cli.py keyfile  /media/usb/Cryptid.encvkey

The password is asked for (twice when encrypting). For unattended use, put it in the
CRYPTID_PASSWORD environment variable or in a file given with --password-file. There is
deliberately no --password option: command lines show up in process lists and shell history.

Exit code:
    0    nothing failed. Files skipped because they exist count as fine, except with --after (see below).
    1    at least one of these:
         - an item failed, or a file or folder could not be read;
         - a damaged file was only recovered in part (--salvage);
         - --after was given, and an original is still there, whole or in part, whatever the reason: it could not be
           removed, it changed meanwhile, the item was skipped...
         - --after was given, and an original was already gone when it was its turn: somebody else took it;
         - --after was given, and removing an original ended in an error that leaves in doubt what is left of it;
         - an original, or a file that --if-exists overwrite replaces, left its place and could not be confirmed to be
           in the Recycle Bin (or Trash);
         - the new password or the key file could not be made or shown (genpass, keyfile).
    2    wrong usage, no password, or one that is refused. Nothing was done.
    130  interrupted: with Ctrl+C or, in the same way, with Ctrl+Break on Windows, and with SIGTERM or SIGHUP on Linux
         (kill, a shutdown, a closed terminal).
"""

from __future__ import annotations

import argparse
import contextlib
import getpass
import os
import signal
import sys
import threading

from cryptography.exceptions import InvalidTag

import cryptid_core as core


def _print(text: str, stream) -> bool:
    """Everything is printed here. False if it could not be: nobody is reading any more (a closed pipe), and that
    changes nothing of what was done with the files, nor the exit code."""
    try:
        print(core.one_line(text), file=stream, flush=True)
        return True
    except (OSError, ValueError):
        return False


def _out(msg: str) -> bool:
    return _print(msg, sys.stdout)


def _err(msg: str) -> bool:
    return _print(msg, sys.stderr)


def _reason(e: BaseException) -> str:
    """The text of an error. An error of the system carries a path, which Python would put in with quotes of its own."""
    if isinstance(e, OSError) and e.strerror and e.filename:
        return f"{e.strerror}: {core.quoted(e.filename)}"
    return str(e) or type(e).__name__


def _terminal() -> bool:
    try:
        return sys.stderr.isatty()
    except (AttributeError, OSError, ValueError):       # there is none, or it is closed
        return False


class _Usage(Exception):
    pass


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        super().error(core.one_line(message))       # it repeats what was typed


# An error about text that cannot be decoded carries that text: here it would be the password. So in these functions the
# error to show is raised once the other one is over, and nothing of it is left in the chain.

def _ask(prompt: str) -> str:
    """What is typed at the terminal, without showing it."""
    pw = wrong = ""
    try:
        pw = getpass.getpass(prompt)
    except EOFError:
        wrong = "No password was typed."
    except UnicodeError:            # the terminal sends accents in another encoding than the one it says it uses
        wrong = core.BAD_PASSWORD
    if pw in ("\x04", "\x1a"):      # on Windows Ctrl+D and Ctrl+Z are characters like any other
        wrong = "No password was typed."
    if wrong:
        raise _Usage(wrong)
    # Windows hands over an emoji in two halves. Together they are the character; a half on its own stays as it is.
    return pw.encode("utf-16-le", "surrogatepass").decode("utf-16-le", "surrogatepass")


def _password_from(path: str) -> str:
    """The first line of a password file."""
    pw = wrong = ""
    try:
        # utf-8-sig: Notepad and PowerShell put an invisible mark at the start of a "UTF-8" file,
        # which must not become part of the password.
        with open(path, "r", encoding="utf-8-sig") as f:
            pw = f.readline().rstrip("\r\n")
    except OSError as e:
        wrong = f"Cannot read the password file: {e.strerror or e}"
    except UnicodeError:
        wrong = "The password file is not UTF-8 text. Save it as UTF-8 and try again."
    if wrong:
        raise _Usage(wrong)
    return pw


def _read_password(args, confirm: bool) -> str:
    if args.password_file is not None:
        pw = _password_from(args.password_file)
    elif os.environ.get("CRYPTID_PASSWORD"):
        pw = os.environ["CRYPTID_PASSWORD"]
    else:
        if not sys.stdin.isatty():
            raise _Usage("No password: set CRYPTID_PASSWORD or use --password-file when not at a terminal.")
        pw = _ask("Password: ")
        if confirm and _ask("Repeat password: ") != pw:
            raise _Usage("The two passwords don't match.")
    if not pw:
        raise _Usage("The password is empty.")
    try:
        pw.encode("utf-8")
    except UnicodeEncodeError:
        valid = False
    else:
        valid = True
    if not valid:
        raise _Usage(core.BAD_PASSWORD)
    return pw


def _progress_printer(name: str):
    if not _terminal():
        return None
    last = [""]

    def show(frac: float, stage: str):
        text = f"  {stage} {int(frac * 100):3d}%  {core.one_line(name)}"[:79]
        if text != last[0]:
            last[0] = text
            _draw("\r" + text.ljust(79))
    return show


def _draw(text: str):
    try:
        sys.stderr.write(text)
        sys.stderr.flush()
    except (OSError, ValueError):
        pass


def _clear_progress():
    if _terminal():
        _draw("\r" + " " * 79 + "\r")


def _encrypted_files(paths):
    """Encrypted files among `paths` (a folder stands for every encrypted file inside it), and how many
    files or folders could not be read. Those count as failed: any of them may be an encrypted file."""
    out, unreadable = [], []
    for p in paths:
        if os.path.isdir(p):
            links = []
            out += core.encrypted_files_in(p, links, unreadable)
            for link in links:
                _err(f"  warning: Not included (link): {core.quoted(link)}")
        else:
            out.append(p)
    for p in unreadable:
        _err(f"FAILED     {core.quoted(p)}: it could not be read, so it was not checked for encrypted files.")
    return out, len(unreadable)


def _warn_cloud(paths, output):
    """What is decrypted can be read by anybody who gets it, and from one of these folders it leaves the computer."""
    folders = map(os.path.abspath, [output] if output else [os.path.dirname(os.path.abspath(p)) for p in paths])
    for folder in {os.path.normcase(f): f for f in folders}.values():
        service = core.cloud_service(folder)
        if service:
            _err(f"  warning: {core.quoted(folder)} seems to be a folder that {service} keeps in the cloud. The files "
                 "restored there are not encrypted, and will be uploaded. To avoid it, choose another folder with -o.")


def _need_name(option: str, value):
    """An empty name is a mistake, and not a harmless one: as a path it stands for the folder one happens to be in."""
    if value is not None and not value.strip():
        raise _Usage(f"{option} was given without a name. If it comes from a variable of a script, that one is empty.")


def _run(args) -> int:
    cmd = args.command
    if cmd == "genpass":
        if not 1 <= args.groups <= MAX_GROUPS:
            raise _Usage(f"--groups: choose a number from 1 to {MAX_GROUPS}.")
        return 0 if _out(core.generate_password(args.groups)) else 1        # nobody saw it: it is of no use
    if cmd == "keyfile":
        _need_name("NEW_FILE", args.path)
        path = args.path if os.path.splitext(args.path)[1] else args.path + "." + core.KEYFILE_EXTENSION
        key_id = core.create_keyfile(path)
        _out(f"Created {core.quoted(path)}")
        _out(f"Key ID: {key_id}")
        _err("Keep it apart from your encrypted files and make a backup copy now: "
             "without it AND the password nothing can be opened.")
        return 0

    if cmd == "encrypt" and args.level and args.kdf:
        raise _Usage("--level and --kdf choose the same thing: use only one of them.")
    for option, value in (("--keyfile", args.keyfile), ("--password-file", args.password_file),
                          ("-o", getattr(args, "output", None)), *(("PATH", p) for p in args.paths)):
        _need_name(option, value)
    paths, failed = (args.paths, 0) if cmd == "encrypt" else _encrypted_files(args.paths)
    if not paths:
        if failed:
            return 1
        raise _Usage("No encrypted files found there.")
    # What "overwrite" must leave alone: every source, and each result (the engine adds those). Also which folder
    # was chosen: made before asking for the password, because typing it gives time to unplug a drive.
    run = core.RunPaths(paths, folder=getattr(args, "output", None))
    if args.password_file:
        run.add(args.password_file, "it is the password file in use")
    if cmd == "decrypt":
        _warn_cloud(paths, args.output)         # before the password: it is a good moment to change one's mind
    password = _read_password(args, confirm=cmd == "encrypt")
    opts = None
    if cmd == "encrypt":
        bits, ok, hint = core.password_feedback(password)
        if not ok and not args.allow_weak:
            raise _Usage(f"{hint.rstrip('.')} (about {bits:.0f} bits). Run the 'genpass' command for a strong one, "
                         "or pass --allow-weak to use this one anyway.")
        try:
            ext = core.clean_extension(args.ext)
        except ValueError as e:
            raise _Usage(f"--ext: {e}")
        level = next((lv.value for lv in core.LEVELS if lv.title.lower() == args.level), core.DEFAULT_LEVEL)
        opts = core.EncryptOptions(
            # Scripts written for --kdf get what they always got, also in how the data is compressed.
            kdf_profile=args.kdf or level, compression=args.compression or ("auto" if args.kdf else None),
            verify=not args.no_verify,
            keyfile=args.keyfile, after=args.after, overwrite=args.if_exists, extension=ext,
            hide_name=args.hide_names, password_file=args.password_file)
    known_ext = (core.DEFAULT_EXTENSION, *(getattr(args, "strip_ext", None) or ()))

    def work(path: str, hooks: core.Hooks) -> core.Result:
        if cmd == "encrypt":
            return core.encrypt_path(path, args.output, password, opts, hooks, run=run)
        if cmd == "verify":
            return core.verify_path(path, password, hooks, keyfile=args.keyfile)
        return core.decrypt_path(path, args.output, password, args.if_exists, hooks, known_ext,
                                 keyfile=args.keyfile, salvage=args.salvage, run=run)

    removing = cmd == "encrypt" and args.after != "keep"
    not_right = told_folder = False
    for path in paths:
        name = os.path.basename(path.rstrip("\\/")) or path
        hooks = core.Hooks(progress=_progress_printer(name), log=None)
        # Ctrl+C has to wait until the result is on screen: whoever presses it needs to know what was finished.
        hold = core.HoldInterrupt(hooks, insist=True)
        r = error = None
        had_folder = run.created
        hold.start()
        try:
            try:
                r = work(path, hooks)
            except (Exception, KeyboardInterrupt) as e:  # noqa: BLE001
                error = e
            hold.insist = False
            # The job has ended, and nothing that happens from here on (a name that cannot be printed, a closed
            # pipe) changes how.
            _clear_progress()
            if error is not None and run.created != had_folder:
                run.drop_folder()
            if run.created and not told_folder:
                told_folder = _err("The folder to save to did not exist, so it was created: "
                                   f"{core.quoted(run.created)}")
            if r is not None:
                _out(_result_line(cmd, name, r, removing))
                for w in r.warnings:
                    _err(f"  warning: {w}")
                not_right |= r.partial or r.unconfirmed or r.replaced_unconfirmed
                not_right |= removing and r.original in ("kept", "partly removed", "unknown")
            elif isinstance(error, core.Skipped):
                _out(f"skipped    {core.quoted(name)}  ({error})")
                not_right |= removing and os.path.lexists(path)
            elif not isinstance(error, (KeyboardInterrupt, core.Cancelled)):
                why = _reason(error)
                if isinstance(error, InvalidTag):
                    both = args.keyfile or (cmd != "encrypt" and core.file_needs_keyfile(path))
                    why = (f"wrong password{' or wrong key file' if both else ''}, or the file is damaged or was "
                           "modified.")
                _err(f"FAILED     {core.quoted(name)}: {why}")
                failed += 1
            for note in run.take_notes():       # a job that ended well has them among its warnings already
                _err(f"  warning: {note}")
            for left in hooks.left:
                _err("  warning: This is unfinished and could not be removed. Look for it and delete it: "
                     f"{core.quoted(left)}")
            if isinstance(error, (KeyboardInterrupt, core.Cancelled)):
                _err("Interrupted." + ("" if hooks.left else " Nothing unfinished was left behind."))
                return 130
            if hooks.cancel.is_set():       # Ctrl+C once there was a finished file: told above, with its path
                _err("Interrupted. The lines above say what was finished.")
                return 130
        finally:
            hold.release()
    return 1 if failed or not_right else 0


def _result_line(cmd: str, name: str, r: core.Result, removing: bool) -> str:
    name, output = core.quoted(name), core.quoted(r.output)
    if cmd == "verify":
        inside = f"contains {', '.join(map(core.quoted, r.names[:3]))}, " if r.names else ""
        return f"intact     {name}  ({inside}{core.size_str(r.out_size)})"
    if cmd == "decrypt":
        return f"{'RECOVERED IN PART' if r.partial else 'decrypted'}  {name} -> {output}"
    line = f"encrypted  {name} -> {output}  ({core.size_str(r.in_size)} -> {core.size_str(r.out_size)})"
    if not removing:
        return line
    what = r.original
    if r.unconfirmed:
        what += ", not confirmed"
    elif what == "unknown":
        what = "in doubt, see the warning"
    elif what == "kept" and r.taken:
        what = "already gone" if r.taken == "all" else "partly gone already, the rest was kept"
    return f"{line}  [original {what}]"


MAX_GROUPS = 40

_IF_EXISTS_HELP = ("if a file with that name exists: rename = keep both, add a number (default); overwrite = move that "
                   "file to the Recycle Bin (Trash on Linux) and give its name to the new one; skip = leave it. If it "
                   "cannot be moved there, both files are kept, the new one with a number: on Windows that is always "
                   "so without PySide6. overwrite never replaces a folder, a link or a key file, nor a file this run "
                   "reads or has just written, nor, with --after trash, delete or wipe, an encrypted file: the new "
                   "item then gets a free name too. A warning always says what was done")

_LEVEL_HELP = ("protection level, which is how much every guess of the password costs: "
               + ", ".join(f"{lv.title.lower()} = {lv.memory_mb} MB of memory" for lv in core.LEVELS)
               + f" (default: {next(lv.title.lower() for lv in core.LEVELS if lv.value == core.DEFAULT_LEVEL)}). "
               "Opening the file needs that memory again. fast also compresses faster, unless --compression is given. "
               "A long password matters more than the level")


def build_parser() -> argparse.ArgumentParser:
    p = _Parser(
        prog="cryptid_cli.py", description="Encrypt, decrypt and verify Cryptid files without the window.",
        epilog="Password: asked for at the terminal, or read from CRYPTID_PASSWORD or --password-file. "
               "There is no recovery: without the password (and the key file, if one was used) the data is gone.")
    p.add_argument("--version", action="version", version=f"Cryptid {core.APP_VERSION}")
    sub = p.add_subparsers(dest="command", required=True)

    def common(sp, keyfile_help):
        sp.add_argument("--keyfile", metavar="FILE", help=keyfile_help)
        sp.add_argument("--password-file", metavar="FILE", help="read the password from the first line of FILE")

    e = sub.add_parser("encrypt", help="encrypt files and folders (each becomes one file)")
    e.add_argument("paths", nargs="+", metavar="PATH")
    e.add_argument("-o", "--output", metavar="DIR", help="where to write (default: next to each original)")
    common(e, "also require this key file to open the result")
    e.add_argument("--hide-names", action="store_true",
                   help="give the encrypted file a random name; the real name is kept inside and restored")
    e.add_argument("--level", choices=[lv.title.lower() for lv in core.LEVELS], help=_LEVEL_HELP)
    e.add_argument("--kdf", choices=("strong", "light", "auto"), help=argparse.SUPPRESS)    # the older --level
    e.add_argument("--compression", choices=("auto", "fast", "lzma", "none"),
                   help="how to compress (default: the one that goes with the level)")
    e.add_argument("--after", choices=("keep", "trash", "delete", "wipe"), default="keep",
                   help="what to do with the original once the encrypted copy was checked (default: keep). Anything "
                        "but keep is refused if the original holds the key file or password file in use; on Windows "
                        "trash needs PySide6. If an original could not be removed completely, a warning says what "
                        "is left and the exit code is 1")
    e.add_argument("--if-exists", choices=("rename", "overwrite", "skip"), default="rename", help=_IF_EXISTS_HELP)
    e.add_argument("--ext", default=core.DEFAULT_EXTENSION, help="extension of the encrypted file (default: enc)")
    e.add_argument("--no-verify", action="store_true", help="skip reading the result back (not with --after)")
    e.add_argument("--allow-weak", action="store_true", help="accept a password the strength check rejects")

    d = sub.add_parser("decrypt", help="restore encrypted files (a folder means every encrypted file in it)")
    d.add_argument("paths", nargs="+", metavar="PATH")
    d.add_argument("-o", "--output", metavar="DIR", help="where to restore to (default: next to each file)")
    common(d, "the key file the files were protected with")
    d.add_argument("--if-exists", choices=("rename", "overwrite", "skip"), default="rename", help=_IF_EXISTS_HELP)
    d.add_argument("--strip-ext", action="append", metavar="EXT",
                   help="a custom extension used when encrypting, removed from restored names (repeatable)")
    d.add_argument("--salvage", action="store_true",
                   help="for a damaged file: keep the part that is still readable instead of nothing")

    v = sub.add_parser("verify", help="check that files are complete and the password opens them; writes nothing")
    v.add_argument("paths", nargs="+", metavar="PATH")
    common(v, "the key file the files were protected with")

    k = sub.add_parser("keyfile", help="create a new random key file (never overwrites)")
    k.add_argument("path", metavar="NEW_FILE")

    g = sub.add_parser("genpass", help="print a random password (about 25 bits per group)")
    g.add_argument("--groups", type=int, default=5,
                   help=f"groups of 5 characters, from 1 to {MAX_GROUPS} (default 5 = 124 bits)")
    return p


@contextlib.contextmanager
def _stopping_like_ctrl_c():
    """Whatever else asks the program to stop does the same as Ctrl+C: otherwise the system ends it on the spot, and
    what was half restored stays on the disk. Only what nobody has changed: with nohup, SIGHUP has to stay ignored."""
    old = {}
    try:
        if threading.current_thread() is threading.main_thread():       # Python allows it nowhere else
            for number in core.STOP_SIGNALS:
                if signal.getsignal(number) == signal.SIG_DFL:
                    old[number] = signal.signal(number, signal.default_int_handler)
        yield
    finally:
        for number, handler in old.items():
            signal.signal(number, handler)


def main(argv=None) -> int:
    with _stopping_like_ctrl_c():
        return _main(argv)


def _main(argv) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="backslashreplace")       # a name its encoding lacks is shown as codes
        except (AttributeError, OSError, ValueError):
            pass
    try:
        return _run(build_parser().parse_args(argv))
    except _Usage as e:
        _err(f"cryptid: {e}")
        return 2
    except KeyboardInterrupt:
        _err("Interrupted.")
        return 130
    except (OSError, ValueError) as e:
        _err(f"cryptid: {_reason(e)}")
        return 1


def _let_go_of_output():
    """Python empties both at the end and, if a pipe is closed, changes the exit code for its own (120)."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.flush()
        except AttributeError:
            pass
        except (OSError, ValueError):
            try:
                os.dup2(os.open(os.devnull, os.O_WRONLY), stream.fileno())
            except (OSError, ValueError):
                pass


if __name__ == "__main__":
    try:
        code = main()
    finally:
        _let_go_of_output()
    sys.exit(code)
