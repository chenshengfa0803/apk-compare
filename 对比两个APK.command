#!/bin/zsh
set -eu
export PATH="/Library/Frameworks/Python.framework/Versions/Current/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"
exec python3 "${0:A:h}/compare.py" --open "$@"
