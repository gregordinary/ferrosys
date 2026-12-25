#!/usr/bin/env python3
"""Hold ci/kani.txt to the proofs in the tree, and run them.

The inventory check is lexical and needs no solver. It fails on a proof the list does not
name, on a line that names no proof, and on a line whose features do not build the family the
proof is in. The run builds each proof alone and fails on one that does not verify, and on one
that reaches a different number of cover points than its line says.
"""

import os
import re
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LIST = ROOT / "ci" / "kani.txt"
CRATE = ROOT / "crates" / "ferrosys"

# A proof is a statement about what one release of the tool checks, so the release is pinned
# as the toolchain and the oracles are.
KANI = "0.69.0"
# How long one proof may take, in seconds. The slowest takes under one minute.
LIMIT = 900

PROOF = re.compile(r"^( *)#\[kani::proof\]\s*\n(?:\1#\[[^\n]*\]\s*\n)*\1fn (\w+)", re.M)
MODULE = re.compile(r"^#\[cfg\(kani\)\]\nmod (\w+) \{$", re.M)
COVERED = re.compile(r"\*\* (\d+) of (\d+) cover properties satisfied")


def listed(text):
    """The lines of the inventory: (features, path, covers)."""
    rows = []
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.startswith("#"):
            continue
        words = line.split()
        if len(words) != 3 or not words[2].isdigit() or words[2] == "0":
            sys.exit(f"ci/kani.txt:{number}: want features, a path and a cover count above zero")
        rows.append((words[0], words[1], int(words[2])))
    return rows


def written(files):
    """The path of every proof in `files`, a map from a path under `src/` to its text."""
    found = []
    for name, text in files.items():
        parts = name.removesuffix(".rs").split("/")
        if parts[-1] in ("mod", "lib"):
            parts.pop()
        modules = [(m.start(), m.group(1)) for m in MODULE.finditer(text)]
        for proof in PROOF.finditer(text):
            inside = [module for at, module in modules if at < proof.start()]
            found.append("::".join(parts + inside[-1:] + [proof.group(2)]))
        if text.count("kani::proof") != len(PROOF.findall(text)):
            found.append(f"{name}: a proof this check cannot read")
    return found


def differences(rows, proofs):
    """What the list and the tree say differently, one line each."""
    names = [path for _, path, _ in rows]
    out = [f"{path}: a proof ci/kani.txt does not list" for path in proofs if path not in names]
    out += [f"{path}: listed, and no proof in the tree" for path in names if path not in proofs]
    out += [f"{path}: listed twice" for path in sorted(set(names)) if names.count(path) > 1]
    for features, path, _ in rows:
        family = path.split("::")[0]
        if family in ("fat", "exfat", "btrfs", "apfs") and family not in features.split(","):
            out.append(f"{path}: listed under {features}, which does not build it")
    return out


def selftest():
    """Each fault the inventory check is for, given to it."""
    source = "#[cfg(kani)]\nmod proofs {\n    #[kani::proof]\n    #[kani::unwind(3)]\n    fn a() {}\n}\n"
    proofs = written({"fat/geometry.rs": source})
    path = "fat::geometry::proofs::a"
    cases = [
        ("a listed proof", differences([("fat", path, 1)], proofs), 0),
        ("an unlisted proof", differences([], proofs), 1),
        ("a stale line", differences([("fat", path, 1), ("fat", "fat::b", 1)], proofs), 1),
        ("a line twice", differences([("fat", path, 1)] * 2, proofs), 1),
        ("another family's features", differences([("exfat", path, 1)], proofs), 1),
        ("a module file", [] if written({"a/mod.rs": source}) == ["a::proofs::a"] else ["path"], 0),
        ("an unread proof", differences([], written({"x.rs": "#[kani::proof] fn a() {}"})), 1),
    ]
    wrong = [name for name, got, want in cases if len(got) != want]
    if wrong:
        sys.exit(f"ci/kani.py: its own cases fail: {', '.join(wrong)}")
    return len(cases)


def prove(row, target):
    """Run one proof. Returns its path, how long it took and what is wrong, or None."""
    features, path, covers = row
    begun = time.monotonic()
    command = ["cargo", "kani", "-p", "ferrosys", "--no-default-features"]
    command += ["--features", features, "--exact", "--harness", path]
    command += ["--target-dir", str(target / path.rsplit("::", 1)[1])]
    fault = None
    try:
        run = subprocess.run(command, cwd=CRATE, capture_output=True, text=True, timeout=LIMIT)
        said = run.stdout + run.stderr
        reached = COVERED.search(said)
        if run.returncode != 0 or "1 successfully verified harnesses, 0 failures" not in said:
            fault = "does not verify\n" + "\n".join(said.splitlines()[-30:])
        elif not reached or reached.groups() != (str(covers), str(covers)):
            seen = " of ".join(reached.groups()) if reached else "none"
            fault = f"reaches {seen} cover points, and ci/kani.txt says {covers}"
    except subprocess.TimeoutExpired:
        fault = f"not finished in {LIMIT} seconds"
    return path, time.monotonic() - begun, fault


def main(argv):
    cases = selftest()
    rows = listed(LIST.read_text(encoding="utf-8"))
    source = CRATE / "src"
    files = {
        str(path.relative_to(source)): path.read_text(encoding="utf-8")
        for path in sorted(source.rglob("*.rs"))
    }
    wrong = differences(rows, written(files))
    if wrong:
        print("\n".join(wrong), file=sys.stderr)
        return 1
    if argv[1:] == ["--inventory"]:
        print(f"proofs: {len(rows)} listed and in the tree, {cases} cases")
        return 0
    if len(argv) > 2 or any(word.startswith("-") for word in argv[1:]):
        sys.exit("usage: ci/kani.sh [--inventory | NAME]")

    try:
        version = subprocess.run(["cargo", "kani", "--version"], capture_output=True, text=True)
    except FileNotFoundError:
        sys.exit("cargo is not on PATH")
    if version.returncode != 0 or f" {KANI} " not in version.stdout + " ":
        sys.exit(
            f"these proofs run under Kani {KANI}: cargo install --locked kani-verifier "
            f"--version {KANI} && cargo kani setup"
        )
    wanted = [row for row in rows if len(argv) == 1 or argv[1] in row[1]]
    if not wanted:
        sys.exit(f"no proof's path contains {argv[1]}")
    target = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")).resolve() / "kani"
    failed = 0
    with ThreadPoolExecutor(int(os.environ.get("FERROSYS_KANI_JOBS", "2"))) as pool:
        for path, seconds, fault in pool.map(lambda row: prove(row, target), wanted):
            print(f"{'FAILED' if fault else 'ok':<7}{seconds:5.0f}s  {path}", flush=True)
            if fault:
                failed += 1
                print(fault, file=sys.stderr)
    print(f"proofs: {len(wanted) - failed} of {len(wanted)} hold")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
