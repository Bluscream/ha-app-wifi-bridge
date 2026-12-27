#!/bin/sh
# Runs every check: check.sh (in python:3.13-alpine)
set -e
cd "$(dirname "$0")"
pip install -q --root-user-action=ignore ruff==0.14.10 mypy==1.19.1 pytest==9.0.2 aiohttp==3.14.5
ruff format --check . && ruff check . && mypy wifi_bridge/bridge tests && pytest -q -p no:cacheprovider
