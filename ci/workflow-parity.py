#!/usr/bin/env python3
"""Hold the workflow and the local gates to one another, command for command.

`ci/preflight.sh` mirrors `.github/workflows/ci.yml`, and a mirror kept by hand rots: a
step is added to one side, or its command edited on one side, and both keep passing. This
reads the workflow and the registry a preflight run wrote and fails where they part:

  * a workflow step no gate accounts for, or a gate naming a step the workflow dropped;
  * a mirrored step whose command is not the command its gate runs, token for token;
  * a mirrored step that runs more than one command, which belongs in a script both call;
  * a variable the workflow gives a step that its gate does not run under, or the reverse;
  * a variable with a pin's name that the workflow gives a job and nothing holds;
  * a step no gate mirrors whose script is not the one read when it was recorded here;
  * a pin the local run asserts that the workflow states differently;
  * an action, or a version of one, that nothing here has acknowledged;
  * a trigger, a permission, a runner or a workflow-wide variable other than the ones here.

The release workflow runs on a tag, after the last push gate, so no gate mirrors it and it is
held whole: each job, with its permissions and its condition, and each of its steps in order.

    workflow-parity.py <ci.yml> <release.yml> <registry>
    workflow-parity.py --digests <ci.yml>      what to record for the steps no gate mirrors
    workflow-parity.py --release <release.yml> what to record for the release workflow

The registry is tab-separated, one line a record:

    gate <label> <NAME=value ...> <argv ...>    a gate, run or skipped, and its command
    skip <label>                                a gate that could not run and has no command
    needle <step name> <text>                   text a workflow step's script must contain
    env <NAME> <value>                          a value some job's `env:` must give NAME

where the fields that hold several words separate them with the unit separator.

The workflow is read as the part of YAML it is written in, and a key or a construct this
does not model is reported and fails: a step that is never reached, a job whose failure is
forgiven and a shell that ignores one each begin with a key, and a key passed over is a gate
switched off in silence. Each run then makes the edits in `EDITS`, every one of which
switches something off, and fails where one of them goes unreported. `RELEASE_EDITS` are the
same for the release workflow.
"""

import hashlib
import re
import shlex
import sys

UNIT = "\x1f"

# Steps deliberately not mirrored, and why, each with the digest of its script in every job
# that has one. Everything else must be a gate.
#
# A step no gate mirrors is one nothing compares, and a name says nothing of what runs under
# it: its script may export a variable to every step after it, or drop the assertion it is
# there for. So the script is held to the one that was read when the digest was recorded,
# with the pins of its job it names. After an edit, read the step and record what
# `--digests` prints.
NOT_APPLICABLE = {
    "Toolchain": (
        "rust-toolchain.toml pins the local channel, and the book gate names it for the "
        "rustdoc mdbook spawns outside the tree",
        {"check": "75c0fa7b71e29a14", "deny": "75c0fa7b71e29a14", "static": "75c0fa7b71e29a14",
         "book": "17dd2b7bcfa9d7f0", "macos": "75c0fa7b71e29a14"},
    ),
    "Toolchain and target": (
        "the cross gates install their own targets",
        {"cross": "96a6d1fe8bbcc82b"},
    ),
    "Install the pinned nightly for rustdoc JSON": (
        "the public API gate installs it",
        {"public-api": "ba99ee6443f157f8"},
    ),
    "Install MSRV toolchain": (
        "the MSRV gate installs it",
        {"msrv": "f339834eeef3bf0a"},
    ),
    "Install mdbook": (
        "the book gate requires the pinned mdbook on PATH",
        {"book": "43f7a19def4d5bcb"},
    ),
    "Install cargo-deny": (
        "the dependency gate requires the pinned cargo-deny on PATH",
        {"deny": "231341cf4aa4a852"},
    ),
    "Install cargo-semver-checks": (
        "the version gate requires the pinned cargo-semver-checks on PATH",
        {"public-api": "7319258ee602dbc5"},
    ),
    "Install the distribution packages the gates and the oracle builds need": (
        "getfattr is required on PATH, and the oracles are asserted where the workflow "
        "builds them",
        {"check": "7a8c41cc376935cd"},
    ),
    "Build e2fsprogs, put it on PATH, pin its config, assert the version": (
        "the version already on PATH is asserted",
        {"check": "04ca6711bd5d83c8"},
    ),
    "Build dosfstools and mtools, put them on PATH, assert the versions": (
        "the versions already on PATH are asserted",
        {"check": "be2116d46c7db4b0"},
    ),
    "Build exfatprogs, put it on PATH, assert the version": (
        "the version already on PATH is asserted",
        {"check": "950851e45ad16a76"},
    ),
    "Build the exFAT populator, put it on PATH, assert the version": (
        "the version already on PATH is asserted",
        {"check": "6a9b85496a877349"},
    ),
    "Build the codec reference, put it on PATH, assert the version": (
        "the version already on PATH is asserted",
        {"check": "51380db661f593fd"},
    ),
    "Build btrfs-progs, put it on PATH, assert the version": (
        "the version already on PATH is asserted",
        {"check": "38fb005703a5421c"},
    ),
    "Build util-linux, put it on PATH, assert the version": (
        "the version already on PATH is asserted",
        {"check": "5eee9b7600d4591d"},
    ),
    "Build parted, put it on PATH, assert the version": (
        "the version already on PATH is asserted",
        {"check": "f6bc457a12989858"},
    ),
    "Fetch the macOS corpus and assert its hash": (
        "the corpus already in the cache is asserted",
        {"check": "9c413f1976a943b6"},
    ),
    "An archive the tar of macOS makes builds an image of each family": (
        "the archive is the one the tar of macOS writes, and the local gates run on no Mac",
        {"macos": "8018a66740a3ba40"},
    ),
}

# Each workflow step, and the gate that mirrors it, by the label that gate registers.
# Matched as a prefix, so a label carrying a target still names its gate.
MIRRORED = {
    "Format": "fmt",
    "Clippy": "clippy",
    "Test": "test (workspace, host tools)",
    "Library lints clean in every configuration it offers":
        "lib lints clean in every configuration",
    "One home per concept": "one home per concept",
    "No body written twice": "no body written twice",
    "No file names another implementation's internals":
        "no file names another implementation's internals",
    "Every format rule in the catalog has its source and test":
        "every format rule in the catalog has its source and test",
    "Every proof is listed": "every proof is listed",
    "Every page that names a family names all of them":
        "every page that names a family names all of them",
    "The guide asks for the version the crate is":
        "the guide asks for the version the crate is",
    "The READMEs state what the tree measures": "the READMEs state what the tree measures",
    "Base library builds and passes its tests without the archive source":
        "base lib without the archive source",
    "Library builds and passes its tests under the default features":
        "lib under the default features",
    "Library builds and passes its tests with ext as the only family":
        "lib with ext as the only family",
    "Library builds and passes its tests with FAT as the only family":
        "lib with FAT as the only family",
    "Library builds and passes its tests with a family and no ext":
        "lib with a family, a source, and a sink, and no ext",
    "Library builds and passes its tests with exFAT as the only family":
        "lib with exFAT as the only family",
    "Library builds and passes its tests with btrfs as the only family":
        "lib with btrfs as the only family",
    "Library builds and passes its tests with btrfs and every decoder":
        "lib with btrfs and every decoder",
    "Library builds and passes its tests with APFS as the only family":
        "lib with APFS as the only family",
    "Library builds and passes its tests with APFS and its decoders":
        "lib with APFS and its decoders",
    "Fuzz targets build and read every seed": "fuzz targets build and read every seed",
    "Fuzz seeds are still readable images": "fuzz seeds are readable images",
    "Fuzz archive seed still parses, and reproduces from its generator":
        "fuzz archive seed parses and reproduces",
    "Rustdoc": "rustdoc (--document-private-items)",
    "Check": "cross: ",
    "The static program builds, twice alike, and works": "static program",
    "Public API matches its snapshot": "public API matches its snapshot",
    "Every dependency floor builds": "every dependency floor builds",
    "A breaking API change comes with a breaking version":
        "an API break comes with a breaking version",
    "cargo check on MSRV": "cargo +",
    "Build crate": "book: build the crate it links against",
    "Build book": "book: mdbook build",
    "Test guide examples against the crate": "book: guide examples against the crate",
    "Dependencies carry no known advisory, and no license this crate cannot grant":
        "advisories, licenses, sources",
}

# The actions the workflow runs, each at the version acknowledged here, with the inputs it is
# given. An action's body is somebody else's script, so a new one, or a new version of one, is
# a new thing running on the runner that nothing here has read, and an input nothing here
# names decides what it does: checkout given a `ref` tests another tree.
ACTIONS = {
    # v5.1.0, each by its commit, since a tag can be moved.
    "actions/checkout": ("fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09", set()),
    "actions/cache": ("caa296126883cff596d87d8935842f9db880ef25", {"path", "key"}),
}

# What decides when the workflow runs, what its token may do, and what every step of it runs
# under. Each is a line nobody reads twice, and each one changed stops the gates or opens
# them to a stranger.
WORKFLOW = {
    "on": {"push": {"branches": "[main]"}, "pull_request": None},
    "env": {"CARGO_TERM_COLOR": "always"},
    "permissions": {"contents": "read"},
}

# The release workflow, as it was read: what `--release` prints. One job holds a token that
# writes to the repository, and it compiles nothing.
RELEASE = {
    "name": "Release",
    "on": {"push": {"tags": "['v[0-9]+.[0-9]+.[0-9]+']"}},
    "env": {"CARGO_TERM_COLOR": "always"},
    "permissions": {"contents": "read"},
    "job build": {
        "name": "build and check",
        "if": "github.server_url == 'https://github.com'",
        "runs-on": "ubuntu-24.04",
    },
    "job build, step 1": {"uses": "actions/checkout@fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09"},
    "job build, step 2": {"name": "Toolchain", "run": "75c0fa7b71e29a14"},
    "job build, step 3": {
        "name": "The static program is what a release says it is",
        "run": "63a1024224c2d784",
    },
    "job build, step 4": {
        "uses": "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9",
        "with": {"name": "release", "path": "dist", "if-no-files-found": "error"},
    },
    "job draft": {
        "name": "draft the release",
        "needs": "build",
        "runs-on": "ubuntu-24.04",
        "permissions": {"contents": "write"},
    },
    "job draft, step 1": {
        "uses": "actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333",
        "with": {"name": "release", "path": "dist"},
    },
    "job draft, step 2": {
        "name": "The archive is the one the build digested",
        "run": "76ce49318e2e9448",
    },
    "job draft, step 3": {
        "name": "Put it on a draft release",
        "run": "64ffa0551a42e8d7",
        "env": {
            "GH_TOKEN": "${{ github.token }}",
            "GH_REPO": "${{ github.repository }}",
        },
    },
}

# The runner every job names: GitHub's image pinned, and a self-hosted runner's own.
RUNS_ON = (
    "${{ github.server_url == 'https://github.com' && 'ubuntu-24.04' || 'ubuntu-latest' }}"
)

# The jobs that run on another machine than every other job does, each with the runner it
# names and the condition it runs under, as they were read. GitHub hosts the one Mac these
# gates reach, so the job that needs a Mac names that image there and runs on that forge
# alone. A job waits for its runner before its condition is read, so on another forge it
# names that forge's runner, which skips it.
MAC = "${{ github.server_url == 'https://github.com' && 'macos-15' || 'ubuntu-latest' }}"
ELSEWHERE = {
    "macos": {"runs-on": MAC, "if": "github.server_url == 'https://github.com'"},
}

# The keys this models, of a job and of a step. A condition, a forgiven failure, a timeout
# and a shell are none of them, and each can switch a gate off. A job of `ELSEWHERE` has the
# condition recorded for it and no other.
JOB_KEYS = {"name", "runs-on", "env", "strategy", "steps"}
RUN_KEYS = {"name", "run", "env"}
USES_KEYS = {"name", "uses", "with"}

# Variables a gate may be given here that the workflow gives its step another way, excused
# on this side alone: a step the workflow gives one runs under it, and is compared like any
# other. The target directory is the one this run keeps to itself.
LOCAL_ONLY = {"CARGO_TARGET_DIR"}
# And the ones a step writes into its job's environment for the steps after it, excused only
# in a job one of whose steps writes it: the channel the book job reads from
# rust-toolchain.toml.
JOB_WRITTEN = {"RUSTUP_TOOLCHAIN"}
WRITES = re.compile(r'\becho\s+"?([A-Za-z_][A-Za-z0-9_]*)=[^>]*>>\s*"?\$GITHUB_ENV\b')

# A job's `env:` entry that names what a later step downloads. It is a pin, held through
# the registry's `env` records or the digest of a step no gate mirrors that reads it, and no
# step runs under it. One that neither holds is a variable every step runs under unread.
PIN = re.compile(r"_(VERSION|SHA256_[A-Z0-9_]+)$")


class Unread(Exception):
    """A line of the workflow outside what this models."""

    def __init__(self, number, what):
        super().__init__(f"line {number}: {what}")


KEY = re.compile(r"^([A-Za-z_][\w.-]*):(?: +(.*))?$")


class Reader:
    """The part of YAML the workflow is written in: mappings, lists, plain and quoted
    scalars on one line, and `|` blocks. Anything else is [`Unread`], the forms that change
    what a line means among them: a comment after a value, an anchor, a scalar that runs on.
    """

    def __init__(self, text):
        self.lines = text.split("\n")
        self.at = 0

    def peek(self):
        """The next line holding anything, as its number, its indent and its text."""
        while self.at < len(self.lines):
            line = self.lines[self.at]
            text = line.strip()
            if text and not text.startswith("#"):
                indent = len(line) - len(line.lstrip(" "))
                if line[indent] == "\t":
                    raise Unread(self.at + 1, "a tab where the indent is")
                return self.at + 1, indent, text
            self.at += 1
        return None

    def node(self, indent):
        """The mapping or the list whose lines begin `indent` spaces in."""
        number, _, text = self.peek()
        if text.startswith("- "):
            return self.sequence(indent)
        if not KEY.match(text):
            raise Unread(number, f"neither a key nor a list item: {text}")
        return self.mapping(indent)

    def sequence(self, indent):
        items = []
        while (found := self.peek()) and found[1] == indent and found[2].startswith("- "):
            # The item is a mapping whose first key stands two columns past the dash.
            line = self.lines[self.at]
            self.lines[self.at] = line[:indent] + "  " + line[indent + 2:]
            _, inner, text = self.peek()
            if inner != indent + 2 or not KEY.match(text):
                raise Unread(found[0], f"a list item that opens on no key: {found[2]}")
            items.append((found[0], self.mapping(inner)))
        self.ends(indent)
        return items

    def mapping(self, indent):
        out = {}
        while (found := self.peek()) and found[1] == indent:
            number, _, text = found
            match = KEY.match(text)
            if not match:
                raise Unread(number, f"no key this reads: {text}")
            key, value = match.group(1), match.group(2)
            if key in out:
                raise Unread(number, f"a second {key!r} in one mapping")
            self.at += 1
            if value == "|":
                out[key] = self.block(indent)
            elif value:
                out[key] = scalar(number, value)
            else:
                inner = self.peek()
                out[key] = self.node(inner[1]) if inner and inner[1] > indent else None
        self.ends(indent)
        return out

    def ends(self, indent):
        """What follows a node stands further left; anything deeper belongs to nothing."""
        found = self.peek()
        if found and found[1] > indent:
            raise Unread(found[0], f"an indent nothing opens: {found[2]}")

    def block(self, indent):
        """The text of a `|` block: every line deeper than its key, less their indent."""
        taken = []
        while self.at < len(self.lines):
            line = self.lines[self.at]
            if line.strip() and len(line) - len(line.lstrip(" ")) <= indent:
                break
            taken.append(line)
            self.at += 1
        while taken and not taken[-1].strip():
            taken.pop()
        if not taken:
            raise Unread(self.at, "a block that holds nothing")
        width = len(taken[0]) - len(taken[0].lstrip(" "))
        return "\n".join(line[width:] for line in taken)


def scalar(number, value):
    """A value on its key's line, unquoted."""
    if value[0] in "\"'":
        if len(value) < 2 or value[-1] != value[0] or value[0] in value[1:-1] or "\\" in value:
            raise Unread(number, f"a quoted value of a form this does not read: {value}")
        return value[1:-1]
    if value[0] in "&*!>|@`%{" or " #" in value or ": " in value:
        raise Unread(number, f"a value of a form this does not read: {value}")
    return value


def unmodelled(where, number, found, modelled):
    """A problem for each key of `found` that `modelled` does not hold."""
    return [
        f"UNMODELLED: {where} (line {number}) has {key!r}, which this does not read"
        for key in found if key not in modelled
    ]


def read_workflow(text):
    """The workflow's jobs, each one's environment, matrix rows and steps, and what about the
    workflow is not what this models."""
    try:
        reader = Reader(text)
        workflow = reader.node(0)
        if reader.peek():
            raise Unread(reader.peek()[0], "a line after the workflow ends")
    except Unread as error:
        return {}, [f"UNREAD: {error}"]

    jobs, problems = {}, unmodelled("the workflow", 1, workflow, {"name", "jobs", *WORKFLOW})
    for key, held in WORKFLOW.items():
        if workflow.get(key) != held:
            problems.append(f"WORKFLOW: `{key}:` is {workflow.get(key)!r}; {held!r} is held here")
    for job_name, body in (workflow.get("jobs") or {}).items():
        where = f"the job {job_name!r}"
        if not isinstance(body, dict):
            problems.append(f"UNMODELLED: {where} is no mapping")
            continue
        elsewhere = ELSEWHERE.get(job_name)
        problems += unmodelled(where, 1, body, JOB_KEYS | ({"if"} if elsewhere else set()))
        if body.get("runs-on") != (elsewhere or {}).get("runs-on", RUNS_ON):
            problems.append(f"RUNNER: {where} runs on {body.get('runs-on')!r}")
        if elsewhere and body.get("if") != elsewhere["if"]:
            problems.append(f"CONDITION: {where} runs if {body.get('if')!r}")
        strategy = body.get("strategy") or {}
        matrix = strategy.get("matrix") or {}
        problems += unmodelled(f"the strategy of {where}", 1, strategy, {"fail-fast", "matrix"})
        problems += unmodelled(f"the matrix of {where}", 1, matrix, {"include"})
        job = {
            "env": body.get("env") or {},
            "matrix": [row for _, row in matrix.get("include") or []],
            "steps": [],
        }
        if not body.get("steps"):
            problems.append(f"UNMODELLED: {where} has no steps")
        for number, step in body.get("steps") or []:
            kind = USES_KEYS if "uses" in step else RUN_KEYS
            problems += unmodelled(f"a step of {where}", number, step, kind)
            job["steps"].append({
                "name": step.get("name"), "run": step.get("run"), "uses": step.get("uses"),
                "with": step.get("with") or {}, "env": step.get("env") or {}, "line": number,
            })
        jobs[job_name] = job
    return jobs, problems


def read_release(text):
    """The release workflow as what is recorded of it: every key of the file and of each job,
    and each step in order, an action by its version and inputs and a script by its digest."""
    try:
        reader = Reader(text)
        workflow = reader.node(0)
        if reader.peek():
            raise Unread(reader.peek()[0], "a line after the workflow ends")
    except Unread as error:
        return None, [f"UNREAD: release.yml, {error}"]
    out = {key: value for key, value in workflow.items() if key != "jobs"}
    for name, body in (workflow.get("jobs") or {}).items():
        if not isinstance(body, dict):
            return None, [f"UNMODELLED: release.yml: the job {name!r} is no mapping"]
        out[f"job {name}"] = {key: value for key, value in body.items() if key != "steps"}
        for number, (_, step) in enumerate(body.get("steps") or [], 1):
            held = dict(step)
            if held.get("run") is not None:
                held["run"] = hashlib.sha256(held["run"].encode()).hexdigest()[:16]
            out[f"job {name}, step {number}"] = held
    return out, []


def compare_release(text):
    """Where the release workflow is not the one recorded."""
    found, problems = read_release(text)
    if found is None:
        return problems
    return [
        f"RELEASE: {key} is {found.get(key)!r}; {RELEASE.get(key)!r} was recorded here. "
        f"Read it, then record it"
        for key in dict.fromkeys([*RELEASE, *found]) if found.get(key) != RELEASE.get(key)
    ] + ([] if list(found) == list(RELEASE) else ["RELEASE: the jobs or keys are in another order"])


def digest(step, job):
    """What an unmirrored step runs: its script and its own variables, and the pins of its
    job the script names."""
    named = {
        key: value for key, value in job["env"].items()
        if re.search(r"\b" + re.escape(key) + r"\b", step["run"])
    }
    given = "".join(f"{key}={value}\n" for key, value in sorted({**named, **step["env"]}.items()))
    return hashlib.sha256((given + step["run"]).encode()).hexdigest()[:16]


def commands(script):
    """The commands a `run:` holds: comment and blank lines out, continuations joined."""
    out, pending = [], ""
    for line in script.split("\n"):
        stripped = line.strip()
        if not pending and (not stripped or stripped.startswith("#")):
            continue
        if stripped.endswith("\\"):
            pending += stripped[:-1] + " "
            continue
        out.append(pending + stripped)
        pending = ""
    if pending:
        out.append(pending)
    return out


def expand(command, job):
    """A command once for each matrix row, with the row's values in place of the
    workflow's expressions; once, as written, for a job with no matrix."""
    names = set(re.findall(r"\$\{\{\s*matrix\.(\w+)\s*\}\}", command))
    if not names:
        if "${{" in command:
            return None
        return [command]
    out = []
    for row in job["matrix"]:
        text = command
        for name in names:
            text = re.sub(r"\$\{\{\s*matrix\." + name + r"\s*\}\}", row.get(name, ""), text)
        out.append(text)
    return out


def split_env(argv):
    """An argv's `env NAME=value ...` prefix as a mapping, and the command after it."""
    given = {}
    if argv and argv[0] == "env":
        argv = argv[1:]
        while argv and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", argv[0]):
            name, _, value = argv[0].partition("=")
            given[name] = value
            argv = argv[1:]
    return given, argv


def same_token(theirs, ours):
    """Whether the workflow's token is the local one. A path under `target/` is the same
    path under whichever target directory the local run keeps."""
    if theirs == ours:
        return True
    return theirs.startswith("target/") and ours.endswith(theirs[len("target"):])


def same_command(theirs, ours):
    return len(theirs) == len(ours) and all(map(same_token, theirs, ours))


def read_registry(text):
    """What a preflight run registered: its gates, every label, and the pins it asserts."""
    gates, labels, needles, pinned_env, problems = [], [], [], [], []
    for line in text.splitlines():
        fields = line.split("\t")
        if fields[0] == "gate" and len(fields) == 4:
            env = dict(pair.split("=", 1) for pair in fields[2].split(UNIT) if pair)
            gates.append((fields[1], env, fields[3].split(UNIT)))
            labels.append(fields[1])
        elif fields[0] == "skip" and len(fields) == 2:
            labels.append(fields[1])
        elif fields[0] == "needle" and len(fields) == 3:
            needles.append((fields[1], fields[2]))
        elif fields[0] == "env" and len(fields) == 3:
            pinned_env.append((fields[1], fields[2]))
        elif line:
            problems.append(f"a registry line this does not read: {line!r}")
    return gates, labels, needles, pinned_env, problems


def compare(workflow, registry):
    """Where the workflow and the registry part, and what was held against what."""
    jobs, problems = read_workflow(workflow)
    gates, labels, needles, pinned_env, unread = registry
    problems = problems + unread

    steps, actions = [], []
    for job_name, job in jobs.items():
        for step in job["steps"]:
            if step["uses"]:
                action, _, version = step["uses"].partition("@")
                actions.append((action, version, step))
                continue
            if step["run"] is None:
                problems.append(f"line {step['line']}: a step in {job_name} runs nothing")
                continue
            if step["name"] is None:
                # A `run:` with no name is a command this cannot account for by name,
                # which is exactly what it must not pass over.
                problems.append(f"line {step['line']}: a `run:` step in {job_name} has no name")
                continue
            steps.append((job_name, job, step))

    seen = {step["name"] for _, _, step in steps}
    known = set(MIRRORED) | set(NOT_APPLICABLE)

    pinned = {key for key, _ in pinned_env}
    for job_name, job in jobs.items():
        digested = "\n".join(
            step["run"] for step in job["steps"]
            if step["run"] and step["name"] in NOT_APPLICABLE
        )
        for key in sorted(key for key in job["env"] if PIN.search(key)):
            if key not in pinned and not re.search(r"\b" + re.escape(key) + r"\b", digested):
                problems.append(
                    f"PIN: the job {job_name!r} gives {key}, which no step held by its digest "
                    f"reads and this run does not pin"
                )

    for action, version, step in actions:
        if action not in ACTIONS:
            problems.append(f"UNKNOWN ACTION: ci.yml runs {action!r}, which nothing here has read")
            continue
        acknowledged, inputs = ACTIONS[action]
        if version != acknowledged:
            problems.append(
                f"ACTION VERSION: ci.yml runs {action}@{version}; "
                f"{acknowledged} is the one acknowledged here"
            )
        for given in sorted(set(step["with"]) - inputs):
            problems.append(f"ACTION INPUT: line {step['line']} gives {action} {given!r}")
    for job_name in sorted(set(ELSEWHERE) - set(jobs)):
        problems.append(f"STALE: the job {job_name!r} is recorded here; ci.yml has none")
    for name in sorted(seen - known):
        problems.append(f"UNCOVERED: ci.yml runs {name!r}; preflight does not mirror it")
    for name in sorted(known - seen):
        problems.append(f"STALE: preflight names {name!r}; ci.yml does not run it")

    for name, (_, recorded) in sorted(NOT_APPLICABLE.items()):
        for job_name in sorted(set(recorded) - {j for j, _, s in steps if s["name"] == name}):
            problems.append(f"STALE: {name!r} is recorded for {job_name!r}, which does not run it")
    for job_name, job, step in steps:
        if step["name"] in NOT_APPLICABLE:
            recorded = NOT_APPLICABLE[step["name"]][1].get(job_name)
            if digest(step, job) != recorded:
                problems.append(
                    f"SCRIPT: {step['name']!r} in {job_name!r} is {digest(step, job)}; "
                    f"{recorded} was recorded here. Read the step, then record it"
                )

    compared = 0
    for job_name, job, step in steps:
        name = step["name"]
        if name not in MIRRORED:
            continue
        label = MIRRORED[name]
        if not any(l.startswith(label) for l in labels):
            problems.append(
                f"UNMIRRORED: {name!r} is claimed by a gate {label!r} this run never registered"
            )
            continue
        lines = commands(step["run"])
        if len(lines) != 1:
            problems.append(
                f"SEVERAL COMMANDS: {name!r} runs {len(lines)}; a mirrored step runs one, "
                f"and a longer body is a script both sides call"
            )
            continue
        expanded = expand(lines[0], job)
        if expanded is None:
            problems.append(f"EXPRESSION: {name!r} holds an expression this does not expand")
            continue
        try:
            theirs = [shlex.split(text) for text in expanded]
        except ValueError as error:
            problems.append(f"UNREADABLE: {name!r}: {error}")
            continue

        # The environment the step runs under: its own, over the job's.
        step_env = {k: v for k, v in job["env"].items() if not PIN.search(k)}
        step_env.update(step["env"])
        written = {
            name for other in job["steps"] for name in WRITES.findall(other["run"] or "")
        }
        excused = LOCAL_ONLY | (JOB_WRITTEN & written)

        mine = [(l, env, argv) for l, env, argv in gates if l.startswith(label)]
        if not mine:
            # Registered as skipped with no command recorded, so nothing to compare.
            problems.append(f"NO COMMAND: the gate {label!r} registered no command for {name!r}")
            continue
        unmatched = list(theirs)
        for gate_label, env, argv in mine:
            given, ours = split_env(argv)
            effective = dict(env)
            effective.update(given)
            match = next((t for t in unmatched if same_command(t, ours)), None)
            if match is None:
                problems.append(
                    f"COMMAND: {name!r} and the gate {gate_label!r} run different commands\n"
                    f"        ci.yml:    {' | '.join(shlex.join(t) for t in theirs)}\n"
                    f"        preflight: {shlex.join(ours)}"
                )
                continue
            unmatched.remove(match)
            compared += 1
            # Both ways: a variable only one side has is an assertion only one side makes.
            for key in sorted(set(step_env) | (set(effective) - excused)):
                if step_env.get(key) != effective.get(key):
                    problems.append(
                        f"ENVIRONMENT: {name!r} runs under {key}={step_env.get(key)!r}; the "
                        f"gate {gate_label!r} runs under {effective.get(key)!r}"
                    )
        for left in unmatched:
            problems.append(f"COMMAND: {name!r} runs {shlex.join(left)!r}; no gate here does")

    by_name = {}
    for _, _, step in steps:
        by_name.setdefault(step["name"], []).append(step["run"])
    for name, needle in needles:
        bodies = by_name.get(name)
        if bodies is None:
            problems.append(f"PIN: no step named {name!r} to hold {needle!r}")
        elif not any(needle in line for body in bodies for line in commands(body)):
            problems.append(f"PIN: {name!r} does not state {needle!r}, which this run asserts")
    for key, value in pinned_env:
        stated = {job["env"][key] for job in jobs.values() if key in job["env"]}
        if stated != {value}:
            problems.append(
                f"PIN: ci.yml gives {key} as {sorted(stated) or 'nothing'}; this run pins {value!r}"
            )
    counts = {
        "distinct run: steps in ci.yml": len(seen),
        "mirrored here": len(set(MIRRORED) & seen),
        "not applicable, by digest": len(set(NOT_APPLICABLE) & seen),
        "commands compared": compared,
        "pins compared": len(needles) + len(pinned_env),
    }
    return problems, counts


# Edits to the workflow that each stop something from gating, as (what, text, its
# replacement). A run makes each in turn and fails where one goes unreported, so a hole in
# the reader shows here and not on the push that falls through it. Where the replacement is
# None the text is appended.
CHECKOUT = f"      - uses: actions/checkout@{ACTIONS['actions/checkout'][0]}\n"
CLIPPY = "      - name: Clippy\n"
JOB = "    name: fmt / clippy / test / doc\n"
JOB_ENV = '      RUSTFLAGS: "-D warnings"\n'
TEST_ENV = '          FERROSYS_REQUIRE_HOST_TOOLS: "1"\n'
MAC_IF = "    if: github.server_url == 'https://github.com'\n"
EDITS = [
    ("a step that is never reached", CLIPPY, CLIPPY + "        if: false\n"),
    ("a step whose failure is forgiven", CLIPPY, CLIPPY + "        continue-on-error: true\n"),
    ("a step under another shell", CLIPPY, CLIPPY + "        shell: bash {0}\n"),
    ("a step in another directory", CLIPPY, CLIPPY + "        working-directory: book\n"),
    ("a job that is never reached", JOB, JOB + "    if: false\n"),
    ("a job whose failure is forgiven", JOB, JOB + "    continue-on-error: true\n"),
    ("a job cut short", JOB, JOB + "    timeout-minutes: 1\n"),
    ("a job under another shell", JOB, JOB + "    defaults:\n      run:\n        shell: sh\n"),
    ("a job on another runner", "ubuntu-24.04", "ubuntu-22.04"),
    ("the Mac's job on another image", "&& 'macos-15' ||", "&& 'macos-latest' ||"),
    ("the Mac's job with no runner on another forge", "    runs-on: " + MAC + "\n",
     "    runs-on: macos-15\n"),
    ("the Mac's job never reached", MAC_IF, "    if: false\n"),
    ("the Mac's job on every forge", MAC_IF, ""),
    ("the Mac's job gone", "\n  macos:\n", "\n  mac:\n"),
    ("the Mac's job with its failure forgiven", MAC_IF, MAC_IF + "    continue-on-error: true\n"),
    ("no run on a push", "  push:\n    branches: [main]\n", ""),
    ("no run on a pull request", "  pull_request:\n", ""),
    ("a run with a stranger's code and this repository's token",
     "  pull_request:\n", "  pull_request_target:\n"),
    ("a token that writes", "  contents: read\n", "  contents: write\n"),
    ("a variable under every step", "  CARGO_TERM_COLOR: always\n",
     "  CARGO_TERM_COLOR: always\n  CARGO_ENCODED_RUSTFLAGS: -Awarnings\n"),
    ("a step on another toolchain", CLIPPY,
     CLIPPY + "        env:\n          RUSTUP_TOOLCHAIN: 1.88.0\n"),
    ("a job on another toolchain", JOB_ENV, JOB_ENV + "      RUSTUP_TOOLCHAIN: 1.88.0\n"),
    ("a step that builds elsewhere", TEST_ENV,
     TEST_ENV + "          CARGO_TARGET_DIR: /tmp/elsewhere\n"),
    ("a variable with a pin's name that nothing reads", JOB_ENV,
     JOB_ENV + '      CARGO_BUILD_JOBS_VERSION: "1"\n'),
    ("a job written at another indent", "", "\n  extra:\n      steps:\n          - run: 'true'\n"),
    ("a job in a flow mapping", "", "\n  extra: {steps: [{run: 'true'}]}\n"),
    ("a step with no name", CLIPPY, "      - run: cargo test\n\n" + CLIPPY),
    ("a step under a name no gate mirrors", CLIPPY,
     "      - name: Toolchain\n        run: cargo test || true\n\n" + CLIPPY),
    ("a variable exported to the steps after", "        run: rustup show\n",
     '        run: |\n          rustup show\n          echo "RUSTFLAGS=" >> "$GITHUB_ENV"\n'),
    ("another tree checked out", CHECKOUT, CHECKOUT + "        with:\n          ref: other\n"),
    ("another release of an action", "actions/cache@" + ACTIONS["actions/cache"][0], "actions/cache@v5"),
    ("a version that is stated and not asserted",
     'echo "::error::e2fsprogs pin mismatch for $t"; exit 1 ;;', 'echo "$t" ;;'),
    ("a download that is not checked", "| sha256sum -c -", "| cat"),
    ("a digest that is not the one pinned", '_SHA256_X86_64: "', '_SHA256_X86_64: "0'),
    ("a suite that may skip its oracles", '          FERROSYS_REQUIRE_HOST_TOOLS: "1"\n', ""),
    ("warnings that are not errors", '    env:\n      RUSTFLAGS: "-D warnings"\n', ""),
    ("a command whose failure is swallowed", "--all-features -- -D warnings\n",
     "--all-features -- -D warnings || true\n"),
    ("a command behind a comment", "run: ci/deny.sh\n", "run: ci/deny.sh # quick\n"),
    ("a target that is not built",
     "          - target: riscv64gc-unknown-linux-gnu\n            flags: --all-targets\n", ""),
    ("a gate that is gone", "      - name: Rustdoc\n", "      - name: Docs\n"),
]


# The same for the release workflow, whose worst edit gives a stranger's code the token.
RELEASE_EDITS = [
    ("a token that writes in the job that compiles", "    if: github.server_url",
     "    permissions:\n      contents: write\n    if: github.server_url"),
    ("a token that writes in every job", "permissions:\n  contents: read\n",
     "permissions:\n  contents: write\n"),
    ("a release on another tag", "tags: ['v[0-9]+.[0-9]+.[0-9]+']", "tags: ['*']"),
    ("a release that is published unread", " --draft --verify-tag", " --verify-tag"),
    ("a program that is not checked", "        run: ci/static-build.sh --release",
     "        run: true || ci/static-build.sh --release"),
    ("an archive that is not checked", "sha256sum -c SHA256SUMS", "true"),
    ("a failure that is forgiven", "    needs: build\n",
     "    needs: build\n    continue-on-error: true\n"),
    ("a step that compiles beside the token", "      - name: Put it on a draft release\n",
     "      - run: cargo build\n\n      - name: Put it on a draft release\n"),
    ("another release of an action", "@cf430e030ddbb5b0abf93d22962f4752f3646cd9", "@v7"),
]


def unreported(name, workflow, edits, problems_of):
    """A problem for each of `edits` to the workflow `name` that `problems_of` does not
    report."""
    problems = []
    for what, text, replacement in edits:
        if text not in workflow:
            problems.append(f"STALE EDIT: {name} no longer holds what {what!r} edits")
            continue
        edited = workflow.replace(text, replacement) if text else workflow + replacement
        if not problems_of(edited):
            problems.append(f"UNREPORTED: {what} passes")
    return problems


def print_digests(workflow):
    jobs, problems = read_workflow(workflow)
    for problem in problems:
        print(problem, file=sys.stderr)
    for job_name, job in jobs.items():
        for step in job["steps"]:
            if step["run"] is not None and step["name"] not in MIRRORED:
                print(f"{digest(step, job)}  {job_name}: {step['name']}")
    return 1 if problems else 0


def print_release(workflow):
    found, problems = read_release(workflow)
    for problem in problems:
        print(problem, file=sys.stderr)
    for key, value in (found or {}).items():
        print(f"    {key!r}: {value!r},")
    return 1 if problems else 0


def main(argv):
    if len(argv) == 3 and argv[1] == "--digests":
        return print_digests(open(argv[2], encoding="utf-8").read())
    if len(argv) == 3 and argv[1] == "--release":
        return print_release(open(argv[2], encoding="utf-8").read())
    if len(argv) != 4:
        print(__doc__, file=sys.stderr)
        return 2
    workflow = open(argv[1], encoding="utf-8").read()
    release = open(argv[2], encoding="utf-8").read()
    registry = read_registry(open(argv[3], encoding="utf-8").read())

    problems, counts = compare(workflow, registry)
    problems += compare_release(release)
    counts["parts of release.yml, as recorded"] = len(RELEASE)
    # Only where the workflow itself is clean: an edit to one that is not reports whatever
    # was wrong already.
    if not problems:
        problems = unreported("ci.yml", workflow, EDITS, lambda text: compare(text, registry)[0])
        problems += unreported("release.yml", release, RELEASE_EDITS, compare_release)
        counts["edits that switch a gate off"] = len(EDITS) + len(RELEASE_EDITS)
    for what, count in counts.items():
        print(f"    {what + ' ':.<34} {count}")
    for problem in problems:
        print(f"    {problem}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
