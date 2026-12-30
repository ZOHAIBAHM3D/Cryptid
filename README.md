<p align="center">
  <img src="banner.png" alt="Cryptid: a horned serpent coiled like a padlock around a document" width="800">
</p>

# Cryptid

Desktop app to encrypt and decrypt files and folders before uploading them to the cloud.
You choose what gets encrypted; each file or folder becomes one `.enc` file.
AES-256-GCM + Argon2id, optional key file as a second factor. Python + PySide6, Windows and Linux.

**There is no recovery.** If you lose the password or the key file, the data is gone.

## Run

64-bit Python 3.10 to 3.14. An up-to-date one, with its security updates, is recommended.

**Windows:** `requirements.bat` once, then `run_cryptid.bat`. `build_exe.bat` builds `dist\Cryptid\Cryptid.exe`.

**Linux:** `bash requirements.sh` once, then `.venv/bin/python cryptid_gui.py`. `bash build_linux.sh` builds a standalone program in `dist/Cryptid`.

The scripts install exact versions and check every download against the hashes in `requirements*.txt`. After updating Cryptid, run `requirements.bat` or `requirements.sh` again.

The logo is in `cryptid.png` and `cryptid.ico`: replace both to use another one, and build the program again if you use the built one.

## What it does

- **Encrypt / Decrypt / Verify.** Verify reads a file completely and writes nothing: use it on the uploaded copy before you delete an original.
- **Key file** (optional): the files then need the password *and* the key file.
- **Hide the file names:** the encrypted file gets a random name; the real one is stored inside and comes back on decrypt.
- **Make a strong password** with "Generate...": 16 to 128 characters (24 at first, about 151 bits), with the kinds you choose: capital and small letters, numbers, symbols, and with or without the ones that look alike. Save it in a password manager: it is not stored anywhere.
- **Password rule:** to encrypt, a password needs at least 16 characters and about 50 bits by Cryptid's own estimate, in which words, dates, sequences and repeats count for little. A weaker one is only used if you say so ("Use this weak password anyway", or `--allow-weak`). It is an estimate: a sentence is easier to guess than it says.
- **Recover what is readable from damaged files:** off by default. A damaged file normally restores nothing; with this option the part before the damage is kept, marked `.partial` / `(incomplete)`, and never replaces an existing file.
- **Three protection levels:** how much work every guess of the password costs. Maximum is the default; you can always choose another. All three use the same encryption. Opening a file needs the memory of the level it was encrypted with.

  | Level | Argon2id settings | Time per file* |
  |---|---|---|
  | Fast (also compresses faster) | 2 passes, 32 MB of memory | 0.04 s |
  | Balanced | 3 passes, 128 MB | 0.13 s |
  | Maximum | 6 passes, 512 MB | 0.94 s |

  \* The password step only, measured on a Ryzen 5 4600G. Each file or folder you encrypt or open takes it once; its size does not matter.
- **If a file with that name already exists,** both are kept. With "Replace it" (`--if-exists overwrite`) the old one goes to the Recycle Bin (Trash on Linux) and the new one takes its name. Where that is not possible, as on some USB sticks and network drives, both stay, and Cryptid says why.
  - Never replaced: folders, links, key files, what the same job still has to read or has just written and, when decrypting or when originals are being removed, encrypted files.
  - In the window, what was made since it was opened is only replaced by a new version of the same original. If that one was removed, or it is no longer the same file, both stay.
  - If the file that was replaced was encrypted, Cryptid says so. It may be the only copy of what it holds: check that before you empty the Recycle Bin.
- **Cloud folders:** before decrypting into a folder that seems to be kept in the cloud (OneDrive, Dropbox, Google Drive and others), the window asks and the command line warns, because what is restored there is not encrypted and would be uploaded. It is a guess from the names of the folders, so it can miss one.
- **After a power cut,** something unfinished can stay in the folder it was being saved to, with a name that starts with `.encv-`. If it was being decrypted, it can be read without the password. Cryptid tells you the next time it saves something there. If no other Cryptid is working in that folder, delete it.
- **Dark by default.** The theme button also offers light, and the one of the system.
- Names the restoring computer cannot store (for example `a:b.txt` on Windows) are renamed instead of failing the restore.
- Originals are only removed after the encrypted copy was read back, decrypted in full and compared. With "delete" and "overwrite, then delete", anything added or changed in the meantime stays. With the Recycle Bin (or Trash) the whole folder is moved, including anything added at the last moment: look for it there.
- If an original could only be removed in part, Cryptid says so and shows the encrypted file, which is then the only copy of what is gone.

## Command line

Same engine and same files, no window. It does not need PySide6, except on Windows for the Recycle Bin: without it `--after trash` is refused, and `--if-exists overwrite` keeps both files. On Windows use `cryptid_cli.bat` instead of `python cryptid_cli.py`.

```
python cryptid_cli.py encrypt Documents photo.jpg -o /mnt/cloud --hide-names
python cryptid_cli.py verify  /mnt/cloud
python cryptid_cli.py decrypt /mnt/cloud -o restored
python cryptid_cli.py genpass
python cryptid_cli.py keyfile /media/usb/Cryptid.encvkey
```

The password is asked for, or read from `CRYPTID_PASSWORD` or `--password-file`. `--level fast|balanced|maximum` chooses the protection level. `genpass` makes a password of about 124 bits. `--help` lists every option.

| Exit code | Meaning |
|---|---|
| 0 | Nothing failed. Files skipped because they already exist are fine, except with `--after trash`, `delete` or `wipe`. |
| 1 | Something failed or has to be looked at: an item failed or could not be read, a damaged file was only recovered in part, an original that had to be removed is still there or was already gone, something could not be confirmed to be in the Recycle Bin, or the new password or key file could not be made. |
| 2 | Wrong usage, no password, or one that is refused. Nothing was done. An empty name for a file or folder (often a variable of a script that is empty) counts too, and so does `--level` together with `--kdf`, its older form. |
| 130 | Interrupted, with Ctrl+C or because the system asked it to stop. |

## What is and is not protected

- Protected: the contents, and the names of everything inside an encrypted folder. Any change inside an encrypted file is detected (wrong byte, missing end, swapped or removed blocks).
- Not detected: each file is checked on its own, so nothing tells you that an encrypted file was deleted, renamed or swapped with another one, or that an older version of it was put back.
- Visible to anyone who has the file: its name (unless names are hidden), size and date, the exact size of the original (for a folder, the sum of its files), the protection level, whether it was compressed, and whether a key file is needed.
- Not kept: permissions, owner, links, and the alternate streams of Windows (extra data that some programs attach to a file). The date is kept for the files in a folder, for files with a hidden name and for `.tar` files; any other single file gets the date on which it is restored.
- The password is the weak point. Every guess costs 32 MB of memory with Fast, 128 MB with Balanced and 512 MB with Maximum, and between a few hundredths of a second and about one second on a normal computer; whoever attacks a file can use many faster ones at once. That stops nothing if the password is short or common. A long password matters more than the level: going from Fast to Maximum helps about as much as one or two more random characters.
- Deleting or overwriting an original does not guarantee it is gone from an SSD, a synced folder or a backup.

The file format is described in [FORMAT.md](FORMAT.md), so files can be read without this app.

