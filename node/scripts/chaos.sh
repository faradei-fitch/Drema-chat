#!/usr/bin/env bash
# Chaos test of the node (tests/chaos.rs): for the given minutes (5 by default) the test edges are
# killed, frozen, made to hang mid-file and restarted, the API goes away and the node is paused,
# while clients keep connecting. Fails if the node ever exits or panics, or does not recover.
#
#   scripts/chaos.sh [minutes]
set -euo pipefail
cd "$(dirname "$0")/.."
minutes="${1:-5}"
CHAOS_SECONDS=$((minutes * 60)) cargo test --release --test chaos -- --ignored --nocapture
