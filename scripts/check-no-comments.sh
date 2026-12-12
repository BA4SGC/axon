#!/usr/bin/env bash
set -euo pipefail

python3 - <<'EOF'
import os
import sys
import tokenize
import io

ROOTS = ["crates", "apps", "tests", "scripts", "sdk", ".github"]
EXTRA_FILES = ["Cargo.toml", "rust-toolchain.toml"]

def scan_c_like(path, text):
    violations = []
    n = len(text)
    i = 0
    line = 1
    while i < n:
        ch = text[i]
        if ch == "\n":
            line += 1
            i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            violations.append((path, line, "C line comment"))
            while i < n and text[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            violations.append((path, line, "C block comment"))
            i += 2
            while i < n:
                if text[i] == "\n":
                    line += 1
                    i += 1
                elif text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    i += 2
                    break
                else:
                    i += 1
            continue
        if ch == '"':
            if text.startswith('"""', i):
                i += 3
                while i < n:
                    if text.startswith('"""', i):
                        i += 3
                        break
                    if text[i] == "\n":
                        line += 1
                    i += 1
                continue
            i += 1
            while i < n:
                if text[i] == "\\":
                    i += 2
                    continue
                if text[i] == '"':
                    i += 1
                    break
                if text[i] == "\n":
                    line += 1
                i += 1
            continue
        if ch == "'":
            i += 1
            while i < n:
                if text[i] == "\\":
                    i += 2
                    continue
                if text[i] == "'":
                    i += 1
                    break
                if text[i] == "\n":
                    line += 1
                i += 1
            continue
        i += 1
    return violations

def scan_rust(path, text):
    violations = []
    n = len(text)
    i = 0
    line = 1
    while i < n:
        ch = text[i]
        if ch == "\n":
            line += 1
            i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            violations.append((path, line, "line comment"))
            while i < n and text[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            violations.append((path, line, "block comment"))
            depth = 1
            i += 2
            while i < n and depth > 0:
                if text[i] == "\n":
                    line += 1
                    i += 1
                elif text[i] == "/" and i + 1 < n and text[i + 1] == "*":
                    depth += 1
                    i += 2
                elif text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    i += 1
            continue
        if ch in ("r", "b") and i + 1 < n:
            if ch == "b" and text[i + 1] == "r":
                j = i + 2
                hashes = 0
                while j < n and text[j] == "#":
                    hashes += 1
                    j += 1
                if j < n and text[j] == '"':
                    i = j + 1
                    end_seq = '"' + "#" * hashes
                    while i < n:
                        if text.startswith(end_seq, i):
                            i += len(end_seq)
                            break
                        if text[i] == "\n":
                            line += 1
                        i += 1
                    continue
            if ch == "r":
                j = i + 1
                hashes = 0
                while j < n and text[j] == "#":
                    hashes += 1
                    j += 1
                if j < n and text[j] == '"':
                    i = j + 1
                    end_seq = '"' + "#" * hashes
                    while i < n:
                        if text.startswith(end_seq, i):
                            i += len(end_seq)
                            break
                        if text[i] == "\n":
                            line += 1
                        i += 1
                    continue
            if ch == "b" and text[i + 1] == '"':
                i += 2
                while i < n:
                    if text[i] == "\\":
                        i += 2
                        continue
                    if text[i] == '"':
                        i += 1
                        break
                    if text[i] == "\n":
                        line += 1
                    i += 1
                continue
            if ch == "b" and text[i + 1] == "'":
                i += 2
                while i < n:
                    if text[i] == "\\":
                        i += 2
                        continue
                    if text[i] == "'":
                        i += 1
                        break
                    i += 1
                continue
        if ch == '"':
            i += 1
            while i < n:
                if text[i] == "\\":
                    i += 2
                    continue
                if text[i] == '"':
                    i += 1
                    break
                if text[i] == "\n":
                    line += 1
                i += 1
            continue
        if ch == "'":
            if i + 2 < n and text[i + 1] == "\\":
                j = i + 2
                while j < n and text[j] != "'" and text[j] != "\n":
                    j += 1
                if j < n and text[j] == "'":
                    i = j + 1
                    continue
            elif i + 2 < n and text[i + 2] == "'":
                i += 3
                continue
            i += 1
            continue
        i += 1
    return violations

def scan_hash_lines(path, text, allow_shebang=False):
    violations = []
    for idx, raw_line in enumerate(text.splitlines(), start=1):
        if allow_shebang and idx == 1 and raw_line.startswith("#!"):
            continue
        in_single = False
        in_double = False
        escaped = False
        for c in raw_line:
            if escaped:
                escaped = False
                continue
            if c == "\\" and in_double:
                escaped = True
                continue
            if c == "'" and not in_double:
                in_single = not in_single
                continue
            if c == '"' and not in_single:
                in_double = not in_double
                continue
            if c == "#" and not in_single and not in_double:
                violations.append((path, idx, "hash comment"))
                break
    return violations

def scan_python(path, text):
    violations = []
    try:
        tokens = tokenize.generate_tokens(io.StringIO(text).readline)
        for tok in tokens:
            if tok.type == tokenize.COMMENT:
                if tok.start[0] == 1 and tok.string.startswith("#!"):
                    continue
                violations.append((path, tok.start[0], "python comment"))
    except tokenize.TokenError:
        pass
    return violations

def scan_xml(path, text):
    violations = []
    idx = 0
    while True:
        pos = text.find("<!--", idx)
        if pos == -1:
            break
        ln = text.count("\n", 0, pos) + 1
        violations.append((path, ln, "xml comment"))
        idx = pos + 4
    return violations

SKIP_DIRS = {".gradle", "build", "target", "jniLibs", ".kotlin"}

files = []
for f in EXTRA_FILES:
    if os.path.isfile(f):
        files.append(f)
for root in ROOTS:
    if not os.path.isdir(root):
        continue
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in sorted(filenames):
            if name in ("local.properties",):
                continue
            files.append(os.path.join(dirpath, name))

all_violations = []
for path in sorted(files):
    if path.endswith((".so", ".a", ".apk", ".jar", ".png", ".webp")):
        continue
    with open(path, "r", encoding="utf-8") as fh:
        content = fh.read()
    if path.endswith(".rs"):
        all_violations.extend(scan_rust(path, content))
    elif path.endswith((".c", ".h", ".cc", ".cpp", ".hpp", ".kt", ".kts", ".java")):
        all_violations.extend(scan_c_like(path, content))
    elif path.endswith(".xml"):
        all_violations.extend(scan_xml(path, content))
    elif path.endswith(".sh"):
        all_violations.extend(scan_hash_lines(path, content, allow_shebang=True))
    elif path.endswith(".py"):
        all_violations.extend(scan_python(path, content))
    elif path.endswith((".toml", ".yml", ".yaml", ".properties", ".pro")):
        all_violations.extend(scan_hash_lines(path, content, allow_shebang=False))

if all_violations:
    print("NO-COMMENTS CHECK FAILED:", file=sys.stderr)
    for p, ln, kind in all_violations[:100]:
        print(f"  - {p}:{ln}: {kind}", file=sys.stderr)
    if len(all_violations) > 100:
        print(f"  ... and {len(all_violations) - 100} more", file=sys.stderr)
    sys.exit(1)

print(f"No-comments check passed across {len(files)} files.")
EOF
