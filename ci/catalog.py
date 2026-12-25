#!/usr/bin/env python3
"""Hold the catalog of format rules to the tree and to its sources.

A row says where one rule of an on-disk format comes from and what shows that this crate holds to
it. `ci/catalog/<family>.json` holds a family's rows:

  id         the source, the clause where there is one, and a word: `EXFAT-1.00:3.4#checksum`
  summary    the rule in this project's own words, at most 80 of them
  direction  `read`, `write` or `both`: which half of the crate the rule binds
  symbols    the definitions that carry it, each as a path under `crates/ferrosys/` and a name
  tests      the tests that fail where it is broken, spelled the same way
  status     `verified`, `partial` or `gap`; the last two carry a `gap` that says what is missing

A rule is documented or observed, and its source says which. `ci/catalog/sources.json` holds the
sources: a document with its edition, address, terms, the date it was fetched and the digest of
what was fetched, or a tool with its version and the script that pins it.

This checks that a row says all of that, that what it names is defined where it says, that a
verified row has a test and a row resting on a tool has one that is run beside the tool, and that
no source goes unused. A rule nobody wrote a row for is one it says nothing of.
"""

import hashlib
import json
import re
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CATALOG = ROOT / "ci" / "catalog"
CRATE = ROOT / "crates" / "ferrosys"

ROW_ID = re.compile(r"([A-Z][A-Z0-9.-]*)(?::(\d+(?:\.\d+)*))?#([a-z0-9]+(?:-[a-z0-9]+)*)")
FIELDS = {"id", "summary", "direction", "symbols", "tests", "status"}
DOCUMENT = {"kind", "title", "edition", "url", "retrieved", "sha256", "terms"}
TOOL = {"kind", "title", "version", "pinned_by"}
MOST_WORDS = 80

DEFINED = r"\b(?:fn|const|static|struct|enum|type|trait)\s+{}\b"
# A test is a function under `#[test]`, with any other attributes and comments between them.
TEST = r"#\[test\]\s*(?:(?:#\[[^\]]*\]|//[^\n]*)\s*)*(?:pub\s+)?fn\s+{}\b"


def resolve(cited, pattern, read):
    """What is wrong with a citation, or None where it names what it says it names."""
    path, sep, name = cited.partition("::")
    if not sep or not re.fullmatch(r"\w+", name):
        return "is not a path and a name"
    text = read(path)
    if text is None:
        return "names a file that is not there"
    if not re.search(pattern.format(name), text):
        return "is not defined there"
    return None


def faults_of_row(row, sources, read):
    """Everything wrong with one row, each as a sentence about it."""
    missing = FIELDS - row.keys()
    if missing:
        return [f"has no {', '.join(sorted(missing))}"]
    found = [f"has a field {extra} no row has" for extra in sorted(row.keys() - FIELDS - {"gap"})]
    parts = ROW_ID.fullmatch(row["id"])
    if not parts:
        return found + ["has an id that is not a source, a clause and a word"]
    source = sources.get(parts[1])
    if source is None:
        found.append(f"rests on {parts[1]}, which the registry does not hold")
    elif source.get("kind") == "document" and not parts[2]:
        found.append("rests on a document and names no clause of it")
    elif source.get("kind") == "tool":
        if parts[2]:
            found.append("rests on a tool and names a clause")
        if not any(test.startswith("tests/") for test in row["tests"]):
            found.append("rests on a tool and names no test under tests/, where the tools are run")
    words = len(row["summary"].split())
    if not 0 < words <= MOST_WORDS:
        found.append(f"has a summary of {words} words, and one has 1 to {MOST_WORDS}")
    if row["direction"] not in ("read", "write", "both"):
        found.append(f"has a direction {row['direction']!r}")
    if row["status"] not in ("verified", "partial", "gap"):
        found.append(f"has a status {row['status']!r}")
    elif row["status"] == "verified":
        if not row["tests"]:
            found.append("is verified and names no test")
        if not row["symbols"]:
            found.append("is verified and names no symbol")
        if "gap" in row:
            found.append("is verified and states a gap")
    elif not row.get("gap", "").strip():
        found.append(f"is {row['status']} and does not state its gap")
    for kind, pattern in (("symbols", DEFINED), ("tests", TEST)):
        for cited in row[kind]:
            if wrong := resolve(cited, pattern, read):
                found.append(f"cites {cited}, which {wrong}")
    return found


def faults_of_source(name, source, read):
    """Everything wrong with one source of the registry."""
    fields = {"document": DOCUMENT, "tool": TOOL}.get(source.get("kind"))
    if fields is None:
        return ["is neither a document nor a tool"]
    if source.keys() != fields:
        return [f"does not hold exactly {', '.join(sorted(fields))}"]
    if source["kind"] == "document":
        found = []
        if not re.fullmatch(r"[0-9a-f]{64}", source["sha256"]):
            found.append("has a digest that is not a SHA-256")
        if not re.fullmatch(r"\d{4}-\d\d-\d\d", source["retrieved"]):
            found.append("has a date that is not one")
        return found
    text = read(source["pinned_by"])
    if text is None:
        return [f"is pinned by {source['pinned_by']}, which is not there"]
    if not re.search(rf"(?<![\d.]){re.escape(source['version'])}(?![\d.]*\d)", text):
        return [f"is at {source['version']}, which {source['pinned_by']} does not pin"]
    return []


def faults(families, sources, read_crate, read_root):
    """Every fault of the catalog, as `where: what`."""
    found = []
    seen = Counter()
    used = set()
    for family, rows in families.items():
        for row in rows:
            name = row.get("id", "a row with no id")
            seen[name] += 1
            if parts := ROW_ID.fullmatch(name):
                used.add(parts[1])
            found += [f"{family}: {name} {what}" for what in faults_of_row(row, sources, read_crate)]
    found += [f"{name} names {n} rows" for name, n in seen.items() if n > 1]
    for name, source in sources.items():
        found += [f"source {name} {what}" for what in faults_of_source(name, source, read_root)]
        if name not in used:
            found.append(f"source {name} is one no row rests on")
    return found


def faults_of_documents(families, sources, directory):
    """What does not hold between the rows and the documents themselves."""
    found = []
    for name, source in sources.items():
        if source["kind"] != "document":
            continue
        at = directory / source["url"].rsplit("/", 1)[-1]
        if not at.is_file():
            found.append(f"source {name} has no {at.name} in {directory}")
            continue
        held = at.read_bytes()
        if (digest := hashlib.sha256(held).hexdigest()) != source["sha256"]:
            found.append(f"source {name} is {digest} and the registry records {source['sha256']}")
        headings = set(re.findall(r"^#+\s+(\d+(?:\.\d+)*)\s", held.decode(), re.MULTILINE))
        for family, rows in families.items():
            for row in rows:
                parts = ROW_ID.fullmatch(row["id"])
                if parts and parts[1] == name and parts[2] not in headings:
                    found.append(f"{family}: {row['id']} names a clause {name} has no heading for")
    return found


def reader(base):
    """A file of `base` by its path, or None; each is read once."""
    held = {}

    def read(path):
        if path not in held:
            at = base / path
            held[path] = at.read_text() if at.is_file() else None
        return held[path]

    return read


def check_the_checker():
    """Hold the rules above to cases, so a gate that finds nothing is one that would."""
    files = {
        "src/a.rs": "pub fn sum() {}\n#[test]\n#[cfg(x)]\nfn sums() {}\nfn helper() {}\n",
        "tests/t.rs": "#[test]\nfn agrees() {}\n",
        "pin.sh": "VERSION=1.4.3\n",
    }
    document = dict(kind="document", title="t", edition="1", url="u/d.md", retrieved="2026-01-01",
                    sha256="0" * 64, terms="x")
    tool = dict(kind="tool", title="t", version="1.4.3", pinned_by="pin.sh")
    sources = {"DOC-A": document, "TOOL": tool}
    row = dict(id="DOC-A:3.4#sum", summary="A rule.", direction="both", symbols=["src/a.rs::sum"],
               tests=["src/a.rs::sums"], status="verified")
    observed = dict(row, id="TOOL#sum", tests=["tests/t.rs::agrees"])

    def found(changed=None, seen=None, **registry):
        rows = [dict(row, **(changed or {})), dict(observed, **(seen or {}))]
        return faults({"f": rows}, dict(sources, **registry), files.get, files.get)

    assert found() == [], found()
    broken = [
        found({"id": "DOC-A#sum"}), found({"id": "DOC-B:1#sum"}), found({"id": "sum"}),
        found({"summary": "word " * 81}), found({"summary": ""}), found({"direction": "in"}),
        found({"status": "done"}), found({"status": "gap"}), found({"status": "partial", "gap": " "}),
        found({"gap": "none"}), found({"tests": []}), found({"symbols": []}),
        found({"symbols": ["src/a.rs::su"]}), found({"symbols": ["src/b.rs::sum"]}),
        found({"tests": ["src/a.rs::helper"]}), found({"extra": 1}), found({"id": "TOOL#sum"}),
        found(seen={"tests": ["src/a.rs::sums"]}), found(seen={"id": "TOOL:3#sum"}),
        found(**{"DOC-C": document}), found(TOOL=dict(tool, version="1.4")),
        found(TOOL=dict(tool, version="4.3")), found(TOOL=dict(tool, pinned_by="no.sh")),
        found(**{"DOC-A": dict(document, sha256="0")}), found(**{"DOC-A": dict(document, terms=None, x=1)}),
    ]
    passed = [at for at, found_ in enumerate(broken) if not found_]
    assert not passed, f"cases {passed} are wrong and were accepted"
    return len(broken)


def main():
    cases = check_the_checker()
    sources = json.loads((CATALOG / "sources.json").read_text())
    families = {
        at.stem: json.loads(at.read_text())
        for at in sorted(CATALOG.glob("*.json"))
        if at.name != "sources.json"
    }
    args = sys.argv[1:]
    rows = [row for held in families.values() for row in held]
    statuses = ", ".join(f"{n} {status}" for status, n in Counter(r["status"] for r in rows).most_common())
    if args == ["--list"]:
        for row in rows:
            print(f"  {row['status']:<9} {row['id']}")
        print(statuses)
        return 0
    found = faults(families, sources, reader(CRATE), reader(ROOT))
    if args[:1] == ["--documents"] and len(args) == 2:
        found += faults_of_documents(families, sources, Path(args[1]))
    elif args:
        print(__doc__)
        return 2
    if found:
        print("The catalog does not hold:\n")
        print("\n".join(f"  {what}" for what in found))
        return 1
    print(f"catalog: {len(rows)} rules of {', '.join(families)}, {statuses}, "
          f"{len(sources)} sources, {cases} cases")
    return 0


if __name__ == "__main__":
    sys.exit(main())
