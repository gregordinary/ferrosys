#!/usr/bin/env python3
"""Find a tracked file that names another implementation's internals.

Driven by ci/provenance.txt, which holds the rules, the names the formats' own documentation
uses, and the reasoning. This is the scanner: it reads every tracked file and its path, finds
each spelling a rule denies, and reports every one that no entry accounts for. A page that
is not UTF-8 is read a byte to a character, so one stray byte hides nothing beside it, and a
file holding a zero byte is read as the text inside it, in one byte to a character and in
two.

Why not grep alone: `fat_type` is a field of this crate and `fat_ent_read` would be a routine
of another implementation, and what tells them apart is whether this tree defines the name,
which no grep knows. So the scanner first collects every identifier the tree's own Rust
defines, and a prefixed identifier the tree defines is the tree's own.

A definition is an item, a field or a parameter, a name a pattern binds, or a key the tree
gives a document it emits, which is the first argument of the call that writes the member.
Any other string literal defines nothing: a name that appears only inside quotes is a name
the tree prints, and where it is a structure's name it is the format's, accounted for by a
`format` line and the document that gives it. A comment defines nothing either, whatever it
ends in, and neither does a name a pattern only reads: a call, a path, a field read through a
dot, or what a match arm's guard tests. A file's name defines one thing: the cargo target a
test or a fuzz target file is, which is run by that name.
"""

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RULES = ROOT / "ci" / "provenance.txt"
# The gate's own two files spell out what they deny.
SELF = {"ci/provenance.py", "ci/provenance.txt"}

# A tree this size has well over this many Rust files. Fewer means the listing went wrong,
# and a gate that scanned nothing would pass.
MIN_RUST_FILES = 50

# A Rust item: the item keywords, `const fn` among them, and `macro_rules!`.
DEFINITION = re.compile(
    r"\b(?:fn|struct|enum|const|static|mod|type|trait|union)\s+(?:fn\s+)?([A-Za-z_]\w*)"
    r"|\bmacro_rules!\s*([A-Za-z_]\w*)"
)
# A field, a parameter, or a field named in a literal or a pattern: a name and a single
# colon. Read from code only, since prose is full of words followed by colons.
BINDING = re.compile(r"\b([a-z_][a-z0-9_]*)\s*:(?!:)")
# Where a pattern stands: left of a match arm's `=>`, left of a `let`'s `=`, and between the
# bars that open a closure. A closure's first bar follows what an expression begins after; a
# bar that follows an operand is an `or`, and what it stands beside is an expression.
PATTERN = re.compile(
    r"^(.*?)=>|\blet\s+(.*?)=|(?:^|[(,=;:{]|\bmove|\breturn)\s*\|([^|]*)\|"
)
# What follows a match arm's pattern and binds nothing: its guard.
GUARD = re.compile(r"\bif\b")
# A name a pattern binds, as against one it reads: a call, a macro, a path or a structure's
# name, and a field or a constant read through a dot.
BOUND = re.compile(r"(?<![\w.:])[a-z_][a-z0-9_]*\b(?!\s*(?:[(!{]|::))")
# A member's key in a document this tree emits: a method call whose first argument is one
# identifier in quotes, with the member's value after it.
KEY = re.compile(r'\.[a-z_][a-z0-9_]*\(\s*"([a-z_][a-z0-9_]*)"\s*,')


class Entry:
    """One line of ci/provenance.txt."""

    def __init__(self, kind, value, reason, line, file=None):
        self.kind = kind
        self.value = value
        self.reason = reason
        self.line = line
        self.file = file
        self.pattern = re.compile(value) if kind in ("path", "macro") else None


def parse(text):
    """Every entry, by kind, in the order written.

    `path` and `macro` carry their regex last, because an extended regex contains `|` and
    splitting on it would silently truncate the pattern: a gate that runs and checks less
    than it claims to.
    """
    kinds = (
        "prefix", "name", "path", "macro", "format", "interface", "operational", "recorded",
        "known",
    )
    entries = {k: [] for k in kinds}
    for n, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.startswith("#"):
            continue
        kind, _, rest = line.partition("|")
        if kind not in entries:
            sys.exit(f"ci/provenance.txt:{n}: unknown kind {kind!r}")
        if kind in ("path", "macro"):
            reason, _, value = rest.partition("|")
            entries[kind].append(Entry(kind, value, reason, n))
        elif kind in ("recorded", "known"):
            parts = rest.split("|", 2)
            if len(parts) != 3:
                sys.exit(f"ci/provenance.txt:{n}: {kind} needs <file>|<spelling>|<why>")
            file, value, reason = parts
            if not (ROOT / file).is_file():
                sys.exit(f"ci/provenance.txt:{n}: {file!r} is not a file in this tree")
            if kind == "recorded" and b"\0" not in (ROOT / file).read_bytes():
                sys.exit(f"ci/provenance.txt:{n}: {file!r} is text, which nothing recorded")
            entries[kind].append(Entry(kind, value, reason, n, file))
        else:
            value, _, reason = rest.partition("|")
            entries[kind].append(Entry(kind, value, reason, n))
        entry = entries[kind][-1]
        if not entry.value or not entry.reason.strip():
            sys.exit(
                f"ci/provenance.txt:{n}: an entry with no reason is not an entry. Say what "
                "the spelling names, or why it stands."
            )
    return entries


# The text inside an image: a run of printable ASCII long enough to spell a name, a byte to
# a character, and the same run two bytes to a character with the low byte first, which is
# how FAT and exFAT store a long name and how a UTF-16 page is written. Read at every offset,
# the second reads a run stored high byte first as well.
RUN = re.compile(rb"[ -~]{5,}")
WIDE_RUN = re.compile(rb"(?:[ -~]\x00){5,}")


def text_of(data):
    """A file's bytes as the text the scanner reads."""
    if b"\0" in data:
        # An image, or a page written two bytes to a character, which decodes as UTF-8 with a
        # zero between its letters: a name in either is published as surely as one on a page.
        runs = [run.decode("ascii") for run in RUN.findall(data)]
        runs += [run.decode("utf-16-le") for run in WIDE_RUN.findall(data)]
        return "\n".join(runs)
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        # A page with a byte of another encoding in it, whose ASCII reads the same in Latin-1.
        return data.decode("latin-1")


def lines(rel, text):
    """What the scanner reads of a file, as (where, line): its path, which every listing of
    the tree prints whatever the file holds, and then each of its lines."""
    yield "path", rel
    yield from enumerate(text.splitlines(), 1)


def tracked():
    """Every tracked file, as (path, text)."""
    listing = subprocess.run(
        ["git", "ls-files", "-z"], cwd=ROOT, capture_output=True, check=True
    ).stdout.decode()
    for rel in listing.split("\0"):
        if not rel or rel in SELF:
            continue
        try:
            data = (ROOT / rel).read_bytes()
        except FileNotFoundError:
            continue  # deleted in the working tree and not yet staged
        yield rel, text_of(data)


# What opens a stretch of a Rust file that is not code: a comment of either kind, or a
# string literal, raw or not. A character literal is here so the quote in `'"'` opens
# nothing; a lifetime has no closing quote and is left alone.
OPENS = re.compile(
    r"//[^\n]*|/\*|\b[bc]?r(?P<hashes>#*)\"|\""
    r"|'(?:\\(?:x[0-9a-fA-F]{2}|u\{[^}]*\}|.)|[^\\'\n])'"
)
STRING = re.compile(r'(?:[^"\\]|\\.)*"', re.DOTALL)
COMMENT_EDGE = re.compile(r"/\*|\*/")


def code_of(text):
    """A Rust file's lines twice: with its comments blanked, and with its string literals
    blanked too. What a comment or a literal held becomes spaces, and its line breaks stay,
    so a line of either is the file's own line.
    """
    def blank(piece):
        return "".join("\n" if c == "\n" else " " for c in piece)

    keyed, bare, at = [], [], 0
    while match := OPENS.search(text, at):
        keyed.append(text[at:match.start()])
        bare.append(text[at:match.start()])
        opener = match.group(0)
        end = match.end()
        literal = False
        if opener.startswith("//"):
            # A line comment ends with its line, whatever its last character is.
            pass
        elif opener.startswith("/*"):
            # Block comments nest.
            depth = 1
            while depth and (edge := COMMENT_EDGE.search(text, end)):
                depth += 1 if edge.group(0) == "/*" else -1
                end = edge.end()
            if depth:
                end = len(text)
        elif match.group("hashes") is not None:
            literal = True
            close = text.find('"' + match.group("hashes"), end)
            end = len(text) if close < 0 else close + 1 + len(match.group("hashes"))
        elif opener.endswith('"'):
            literal = True
            close = STRING.match(text, end)
            end = close.end() if close else len(text)
        piece = text[match.start():end]
        keyed.append(piece if literal else blank(piece))
        bare.append(blank(piece))
        at = end
    keyed.append(text[at:])
    bare.append(text[at:])
    return "".join(keyed).split("\n"), "".join(bare).split("\n")


def defined_in(text):
    """Every identifier the Rust in `text` defines."""
    names = set()
    for keyed, code in zip(*code_of(text)):
        names.update(KEY.findall(keyed))
        for match in DEFINITION.finditer(code):
            names.update(g for g in match.groups() if g)
        names.update(BINDING.findall(code))
        for match in PATTERN.finditer(code):
            arm, bound, closure = match.groups()
            if arm:
                bound = GUARD.split(arm, 1)[0]
            for group in (bound, closure):
                if group:
                    names.update(BOUND.findall(group))
    return names


# A cargo target named by its file: an integration test, and a fuzz target.
TARGET = re.compile(r"(?:^|/)(?:tests|fuzz_targets)/([^/]+)\.rs$")


def target_name(rel):
    """The cargo target the file at `rel` is, by the name it is run by, or None."""
    target = TARGET.search(rel)
    return target.group(1) if target else None


def own_names(files):
    """Every identifier this tree's Rust defines, and the name of every cargo target a test
    or a fuzz target file is."""
    names = set()
    rust = 0
    for rel, text in files:
        if rel.endswith(".rs"):
            rust += 1
            names |= defined_in(text)
        if target := target_name(rel):
            names.add(target)
    if rust < MIN_RUST_FILES:
        sys.exit(f"only {rust} Rust files found: the gate would pass by looking at nothing")
    return names


# What the scanner takes from Rust text as a name the text defines, and what it must not: a
# name in a comment, or in a string literal in any of the ways one is written, defines
# nothing. Each case is the text, the names it defines, and the names it only mentions.
CASES = [
    ('fn ours(field: u8) { let bound = 1; }', {"ours", "field", "bound"}, set()),
    ('o.u64("member", 1);', {"member"}, set()),
    ('const H: &str = "theirs: see above";', {"H"}, {"theirs"}),
    ('let h = "one \\\n  theirs: two";', {"h"}, {"theirs"}),
    ('let h = r#"a "quoted" theirs: two"#; let k = 1;', {"h", "k"}, {"theirs"}),
    ("let q = '\"'; // theirs: one\nlet k = '\"';", {"q", "k"}, {"theirs"}),
    ('/* theirs: /* nested */ theirs: */ fn ours<\'a>(x: &\'a str) {}', {"ours", "x"}, {"theirs"}),
    ('let h = "//"; let k = 1;', {"h", "k"}, set()),
    ('// a comment that ends "quoted"\nconst H: &str = "theirs: x";', {"H"}, {"theirs"}),
    ('fn f(a: u8, b: u8) -> u8 { a | theirs(b) | a }', {"f", "a", "b"}, {"theirs"}),
    ('fn f(a: u8) -> u8 { a | theirs | a }', {"f", "a"}, {"theirs"}),
    ('match a { x if theirs(x) => 1, _ => 0 }', {"x"}, {"theirs"}),
    ('match a { x if x == theirs => 1, _ => 0 }', {"x"}, {"theirs"}),
    ('Some(ours) => theirs(ours),', {"ours"}, {"theirs"}),
    ('let Ours { field, .. } = x.theirs;', {"field"}, {"theirs"}),
    ('v.iter().map(|ours| ours + 1); move |(a, b)| a', {"ours", "a", "b"}, set()),
]


# What the scanner reads of a file, by its path and its bytes: the spelling each case holds
# is one it must read there, on a page in any encoding, inside an image, or in the path alone.
READS = [
    ("book/src/theirs_name.md", b""),
    ("crates/ferrosys/tests/fixtures/theirs_name.img", b"\0"),
    ("README.md", b"see theirs_name \xe9\n"),
    ("book/src/notes.txt", "see theirs_name\n".encode("utf-16-le")),
    ("book/src/notes.txt", "see theirs_name\n".encode("utf-16")),
    ("book/src/notes.txt", "see theirs_name\n".encode("utf-16-be")),
    ("crates/ferrosys/tests/fixtures/x.img", b"\0" * 9 + b"theirs_name" + b"\0" * 9),
    ("crates/ferrosys/tests/fixtures/x.img",
     b"\0" * 9 + "theirs_name".encode("utf-16-le") + b"\0" * 9),
]
# The names a file's path gives the tree: the cargo target a test or a fuzz target file is,
# and nothing for any other file, whatever it is called.
TARGETS = [
    ("crates/ferrosys/tests/ours.rs", "ours"),
    ("crates/ferrosys/fuzz/fuzz_targets/ours.rs", "ours"),
    ("crates/ferrosys/tests/util/mod.rs", None),
    ("crates/ferrosys/src/theirs.rs", None),
    ("crates/ferrosys/tests/fixtures/theirs.img", None),
    ("book/src/theirs.md", None),
]
SPELLED = re.compile(r"(?<![A-Za-z0-9_])theirs_name(?![A-Za-z0-9_])")


def selftest():
    """Hold the reading of a Rust file to `CASES`, of any file to `READS`, and of a path to
    `TARGETS`."""
    failures = []
    for text, defines, mentions in CASES:
        names = defined_in(text)
        if not defines <= names or names & mentions:
            failures.append(f"{text!r} defines {sorted(names)}")
    for rel, data in READS:
        if not any(SPELLED.search(line) for _, line in lines(rel, text_of(data))):
            failures.append(f"{rel} holding {data!r} is read as naming nothing")
    for rel, name in TARGETS:
        if target_name(rel) != name:
            failures.append(f"{rel} is read as the target {target_name(rel)!r}")
    return failures


def main():
    if not RULES.is_file():
        sys.exit("ci/provenance.txt is not readable: the gate has no rules to run")
    entries = parse(RULES.read_text())
    if not entries["prefix"] or not entries["path"]:
        sys.exit("ci/provenance.txt declares no prefixes or no paths: a gate that checks "
                 "nothing passes")

    if failures := selftest():
        print("The scanner does not read what it is held to read.\n")
        for failure in failures:
            print(f"  {failure}")
        return 1

    if "--list" in sys.argv[1:]:
        for kind in ("prefix", "name", "path", "macro"):
            for e in entries[kind]:
                print(f"  {kind:<6} {e.value}")
                print(f"         {e.reason}")
        for kind in ("format", "interface", "operational", "recorded", "known"):
            print(f"  {len(entries[kind])} {kind} entries")
        return 0

    files = list(tracked())
    own = own_names(files)

    prefixes = sorted((e.value for e in entries["prefix"]), key=len, reverse=True)
    prefixed = re.compile(
        r"(?<![A-Za-z0-9_])((?:" + "|".join(map(re.escape, prefixes)) + r")[A-Za-z0-9_]*)"
    )
    names = {e.value: e for e in entries["name"]}
    named = re.compile(
        r"(?<![A-Za-z0-9_])(" + "|".join(map(re.escape, names)) + r")(?![A-Za-z0-9_])"
    ) if names else None
    format_names = {e.value: e for e in entries["format"]}
    interface = {e.value: e for e in entries["interface"]}
    operational = {e.value: e for e in entries["operational"]}
    known = {(e.file, e.value): e for e in entries["recorded"] + entries["known"]}

    used = set()
    findings = []

    def account(rel, n, line, spelling, rule):
        entry = known.get((rel, spelling))
        if entry:
            used.add(id(entry))
            return
        findings.append((rel, n, line.strip(), spelling, rule))

    def scan(rel, n, line):
        for token in prefixed.findall(line):
            for table in (format_names, interface):
                if token in table:
                    used.add(id(table[token]))
                    break
            else:
                if token not in own:
                    account(rel, n, line, token, "a routine of another implementation")
        if named:
            for token in named.findall(line):
                account(rel, n, line, token, names[token].reason)
        for e in entries["macro"]:
            for match in e.pattern.finditer(line):
                account(rel, n, line, match.group(0), e.reason)
        if rel in operational:
            used.add(id(operational[rel]))
            return
        for e in entries["path"]:
            for match in e.pattern.finditer(line):
                account(rel, n, line, match.group(0), e.reason)

    for rel, text in files:
        for n, line in lines(rel, text):
            scan(rel, n, line)

    stale = [
        e
        for kind in ("format", "interface", "operational", "recorded", "known")
        for e in entries[kind]
        if id(e) not in used
    ]

    if findings:
        print("A file names another implementation's internals.\n")
        for rel, n, line, spelling, rule in findings:
            print(f"  {rel}:{n}  {spelling}")
            print(f"      {line}")
            print(f"      {rule}\n")
        print("Describe the rule in the format's own terms — the structure its documentation")
        print("names, or what a tool or a kernel is observed to do — rather than by the")
        print("routine in another implementation that applies it. A name the format's")
        print("documentation uses is a `format` line in ci/provenance.txt, with the document.")
        return 1

    if stale:
        print("An entry in ci/provenance.txt accounts for nothing in the tree.\n")
        for e in stale:
            where = f"{e.file}: " if e.file else ""
            print(f"  line {e.line}: {e.kind} {where}{e.value}")
        print()
        print("The spelling it accounted for is gone, so the line goes too. A `known` line")
        print("only ever leaves: it is never added back for a new spelling.")
        return 1

    print(
        f"provenance: {len(files)} files, {len(entries['prefix'])} prefixes, "
        f"{len(entries['path'])} source paths, {len(entries['known'])} known spellings, "
        "nothing new"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
