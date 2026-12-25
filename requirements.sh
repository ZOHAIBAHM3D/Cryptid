#!/usr/bin/env bash
# Creates a private Python environment (.venv) with everything Cryptid needs.
set -e
cd "$(dirname "$0")"
# -I keeps Python from importing a pip.py or venv.py left next to this script.
python3 -I -m venv .venv
# Exact versions. pip checks everything it downloads against the hashes in the file, but a package that
# is already installed at that version is kept as it is, without checking it again. To have all of them
# checked, delete .venv and run this file again.
.venv/bin/python -I -m pip install --disable-pip-version-check --require-hashes -r requirements.txt
echo
echo "Done. Start the app with:  .venv/bin/python cryptid_gui.py"
echo "If the window does not open on Debian/Ubuntu: sudo apt install libxcb-cursor0"
