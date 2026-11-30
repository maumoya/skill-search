#!/usr/bin/env bash
# Copy this case's input files into the eval workspace. Local copy only.
set -euo pipefail
cp -R "$(dirname "$0")/files/." .
