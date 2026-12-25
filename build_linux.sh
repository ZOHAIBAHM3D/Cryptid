#!/usr/bin/env bash
# Builds a standalone Cryptid program: dist/Cryptid/Cryptid
set -e
cd "$(dirname "$0")"
project=$PWD
# -I does not reach the processes PyInstaller starts, and those would obey PYTHONPATH and the like.
unset "${!PYTHON@}"
[ -d .venv ] || bash ./requirements.sh
# -I keeps Python from importing a pip.py left next to this script. Exact versions: pip checks what it
# downloads by hash, but keeps a package that is already installed at that version without checking it.
.venv/bin/python -I -m pip install --disable-pip-version-check --require-hashes -r requirements-build.txt

# PyInstaller looks for modules next to the program first, also with -I: a base64.py left in this folder
# would run during the build and end up inside the program. So it builds from a new folder that only has
# a copy of Cryptid's own files.
build=$(mktemp -d "${TMPDIR:-/tmp}/cryptid-build-XXXXXXXXXX")
trap 'echo "The build used this temporary folder, which you can delete now:  $build"' EXIT
mkdir "$build/src"
cp cryptid_*.py cryptid.png "$build/src/"
cd "$build/src"
"$project/.venv/bin/python" -I -m PyInstaller --noconfirm --clean --windowed --name Cryptid \
    --distpath "$project/dist" --workpath "$build/work" --specpath "$build" \
    --collect-all argon2 --collect-all _argon2_cffi_bindings \
    --collect-all send2trash --add-data "$build/src/cryptid.png:." cryptid_gui.py
echo
echo "Done. Run:  dist/Cryptid/Cryptid"
echo "To share it, copy the whole dist/Cryptid folder."
