#!/usr/bin/env bash
set -euo pipefail

cargo run --quiet -p axon-sdk-ffi --example gen_header -- --check
