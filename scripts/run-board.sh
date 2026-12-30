#!/bin/sh
# Runs the board as a Sprite service.
#
# The service runner does not inherit the working directory the service was
# registered from, so this script does the cd itself.
set -e
cd "$(dirname "$0")/.."
exec python3 -m krampus serve --port "${PORT:-8080}"
