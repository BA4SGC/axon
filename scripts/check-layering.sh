#!/usr/bin/env bash
set -euo pipefail

# Enforces the strict 7-layer dependency whitelist defined in docs/02-architecture.md §3.2.

python3 - <<'EOF'
import json
import subprocess
import sys

raw = subprocess.check_output(
    ["cargo", "metadata", "--format-version", "1"],
    text=True,
)
meta = json.loads(raw)

packages_by_id = {p["id"]: p for p in meta["packages"]}
workspace_member_ids = set(meta["workspace_members"])
workspace_names = {packages_by_id[i]["name"] for i in workspace_member_ids}

# Internal crate dependency whitelist (docs/02-architecture.md §3.2)
INTERNAL_WHITELIST = {
    "axon-wire": set(),
    "axon-crypto": set(),
    "axon-transport": {"axon-wire"},
    "axon-relay-core": {"axon-wire"},
    "axon-core": {"axon-wire", "axon-crypto", "axon-transport"},
    "axon-svc-im": {"axon-wire", "axon-crypto", "axon-core"},
    "axon-svc-remote": {"axon-wire", "axon-crypto", "axon-core"},
    "axon-sdk-ffi": {"axon-wire", "axon-core", "axon-svc-im", "axon-svc-remote"},
    "axond": {"axon-core", "axon-svc-im", "axon-svc-remote"},
    "axon-cli": {"axon-core", "axon-svc-im", "axon-svc-remote"},
    "axon-relay": {"axon-wire", "axon-relay-core"},
}

# Integration test crates exempt from production layer whitelist
TEST_ONLY_CRATES = {"axon-e2e"}

# Forbidden transitive normal dependencies
FORBIDDEN_TRANSITIVE = {
    "axon-wire": {
        "tokio", "mio", "socket2", "rustls", "tokio-rustls",
        "snow", "ed25519-dalek", "x25519-dalek", "chacha20poly1305",
        "blake3", "ring", "aws-lc-rs", "openssl",
    },
    "axon-relay-core": {
        "snow", "x25519-dalek", "chacha20poly1305", "tokio", "rustls",
        "axon-crypto", "axon-core", "axon-svc-im", "axon-svc-remote", "axon-sdk-ffi",
    },
    "axon-relay": {
        "snow", "x25519-dalek", "chacha20poly1305",
        "axon-crypto", "axon-core", "axon-svc-im", "axon-svc-remote", "axon-sdk-ffi",
    },
    "axon-transport": {
        "snow", "ed25519-dalek", "x25519-dalek", "chacha20poly1305",
        "axon-crypto", "axon-core", "axon-svc-im", "axon-svc-remote",
    },
}

resolve_nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}

def collect_normal_transitive(root_id):
    visited = set()
    stack = [root_id]
    while stack:
        cur = stack.pop()
        node = resolve_nodes.get(cur)
        if not node:
            continue
        for dep in node.get("deps", []):
            # Check if this edge is a normal or build dependency (ignore dev-only)
            kinds = dep.get("dep_kinds", [])
            is_non_dev = any(k.get("kind") in (None, "build") for k in kinds)
            if not is_non_dev:
                continue
            dep_id = dep["pkg"]
            if dep_id not in visited:
                visited.add(dep_id)
                stack.append(dep_id)
    return {packages_by_id[i]["name"] for i in visited}

errors = []

for pkg_id in workspace_member_ids:
    pkg = packages_by_id[pkg_id]
    name = pkg["name"]
    if name in TEST_ONLY_CRATES:
        continue
    if name not in INTERNAL_WHITELIST:
        errors.append(f"Unknown workspace crate '{name}' not registered in docs/02-architecture.md whitelist")
        continue

    allowed = INTERNAL_WHITELIST[name]
    for dep in pkg["dependencies"]:
        # Only check normal and build deps; dev-dependencies may use test helpers
        if dep.get("kind") == "dev":
            continue
        dep_name = dep["name"]
        if dep_name in workspace_names and dep_name not in allowed:
            errors.append(
                f"Layer violation: '{name}' depends on internal crate '{dep_name}', allowed: {sorted(allowed)}"
            )

    if name in FORBIDDEN_TRANSITIVE:
        transitive = collect_normal_transitive(pkg_id)
        bad = sorted(transitive & FORBIDDEN_TRANSITIVE[name])
        if bad:
            errors.append(
                f"Forbidden transitive dependency in '{name}': {bad}"
            )

if errors:
    print("LAYERING CHECK FAILED:", file=sys.stderr)
    for err in errors:
        print(f"  - {err}", file=sys.stderr)
    sys.exit(1)

print("Layering check passed for all workspace crates.")
EOF
