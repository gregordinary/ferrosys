#!/usr/bin/env python3
"""Hold the workflow and the local gates to one another, command for command.

`ci/preflight.sh` mirrors `.github/workflows/ci.yml`, and a mirror kept by hand rots: a
step is added to one side, or its command edited on one side, and both keep passing. This
reads the workflow and the registry a preflight run wrote and fails where they part:

  * a workflow step no gate accounts for, or a gate naming a step the workflow dropped;
  * a mirrored step whose command is not the command its gate runs, token for token;
  * a mirrored step that runs more than one command, which belongs in a script both call;
  * an environment variable the workflow gives a step that its gate does not run under;
  * a pin the local run asserts that the workflow states differently;
  * an action, or a version of one, that nothing here has acknowledged.

    workflow-parity.py <ci.yml> <registry>

The registry is tab-separated, one line a record:

    gate <label> <NAME=value ...> <argv ...>    a gate, run or skipped, and its command
    skip <label>                                a gate that could not run and has no command
    needle <step name> <text>                   text a workflow step's script must contain
    env <NAME> <value>                          a value some job's `env:` must give NAME

where the fields that hold several words separate them with the unit separator.

The workflow is read by its shape, which is the shape this file is written in: jobs two
spaces in, their keys four, steps six, a step's keys eight. A construct outside that shape
is reported and fails, because a step this cannot read is a command it cannot compare.
"""

import re
import shlex
import sys

UNIT = "\x1f"

# Steps deliberately not mirrored, and why. Everything else must be a gate.
NOT_APPLICABLE = {
    "Toolchain": "rust-toolchain.toml pins the local channel, and the book gate names it "
                 "for the rustdoc mdbook spawns outside the tree",
    "Toolchain and target": "the cross gates install their own targets",
    "Install the pinned nightly for rustdoc JSON": "the public API gate installs it",
    "Install MSRV toolchain": "the MSRV gate installs it",
    "Install mdbook": "the book gate requires the pinned mdbook on PATH",
    "Install cargo-deny": "the dependency gate requires the pinned cargo-deny on PATH",
    "Install cargo-semver-checks":
        "the version gate requires the pinned cargo-semver-checks on PATH",
    "Install the distribution packages the gates and the oracle builds need":
        "getfattr is required on PATH, and the oracles are asserted where the workflow "
        "builds them",
    "Build e2fsprogs, put it on PATH, pin its config, assert the version":
        "the version already on PATH is asserted",
    "Build dosfstools and mtools, put them on PATH, assert the versions":
        "the versions already on PATH are asserted",
    "Build exfatprogs, put it on PATH, assert the version":
        "the version already on PATH is asserted",
    "Build the exFAT populator, put it on PATH, assert the version":
        "the version already on PATH is asserted",
    "Build the codec reference, put it on PATH, assert the version":
        "the version already on PATH is asserted",
    "Build btrfs-progs, put it on PATH, assert the version":
        "the version already on PATH is asserted",
    "Fetch the APFS corpus and assert its hash":
        "the corpus already in the cache is asserted",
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
    "Every page that names a family names all of them":
        "every page that names a family names all of them",
    "The guide asks for the version the crate is":
        "the guide asks for the version the crate is",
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
    "Fuzz targets still type-check": "fuzz targets type-check",
    "Fuzz seeds are still readable images": "fuzz seeds are readable images",
    "Fuzz archive seed still parses, and reproduces from its generator":
        "fuzz archive seed parses and reproduces",
    "Rustdoc": "rustdoc (--document-private-items)",
    "Check": "cross: ",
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

# The actions the workflow runs, each at the version acknowledged here. An action's body is
# somebody else's script, so a new one, or a new version of one, is a new thing running on
# the runner that nothing here has read.
ACTIONS = {"actions/checkout": "v5", "actions/cache": "v5"}

# Variables a gate may be given here that the workflow gives its step another way: the
# target directory this run keeps to itself, and the channel the book job writes into the
# job's environment from rust-toolchain.toml.
LOCAL_ONLY = {"CARGO_TARGET_DIR", "RUSTUP_TOOLCHAIN"}

# Variables that change what a compiler accepts. A gate runs under exactly the value its
# step has, and under none where the step has none.
BOTH_WAYS = {"RUSTFLAGS", "RUSTDOCFLAGS"}

# A job's `env:` entry that names what a later step downloads. It is a pin, held through
# the registry's `env` records, and no step runs under it.
PIN = re.compile(r"_(VERSION|SHA256_[A-Z0-9_]+)$")


def unquote(value):
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return value[1:-1]
    return value


def read_workflow(path):
    """The workflow's jobs: each one's environment, matrix rows and steps."""
    jobs, problems = {}, []
    job = step = None
    block = None            # (owner dict, key, indent) while inside a `|` scalar
    section = None          # "job-env", "step-env", "with", or None
    in_jobs = False
    matrix_row = None

    def close_block():
        nonlocal block
        block = None

    for number, raw in enumerate(open(path, encoding="utf-8"), start=1):
        line = raw.rstrip("\n")
        indent = len(line) - len(line.lstrip(" "))
        text = line.strip()

        if block is not None:
            owner, key, at = block
            if not text or indent >= at:
                owner[key].append(line[at:] if text else "")
                continue
            close_block()

        if not text or text.startswith("#"):
            continue
        if indent == 0:
            in_jobs = text == "jobs:"
            job = step = section = None
            continue
        if not in_jobs:
            continue

        if indent == 2 and text.endswith(":"):
            job = {"env": {}, "matrix": [], "steps": []}
            jobs[text[:-1]] = job
            step = section = matrix_row = None
            continue
        if job is None:
            problems.append(f"line {number}: a key outside any job: {text}")
            continue

        if indent == 4:
            section = "job-env" if text == "env:" else None
            step = None
            continue
        if section == "job-env" and indent == 6:
            key, _, value = text.partition(":")
            job["env"][key.strip()] = unquote(value)
            continue

        # A matrix row: `- target: x` and the keys under it, anywhere under `strategy:`.
        row = re.match(r"^- (target|flags):\s*(.*)$", text)
        if row and indent == 10 and step is None:
            matrix_row = {row.group(1): unquote(row.group(2))}
            job["matrix"].append(matrix_row)
            continue
        if matrix_row is not None and indent == 12 and step is None:
            key, _, value = text.partition(":")
            matrix_row[key.strip()] = unquote(value)
            continue

        if indent == 6 and text.startswith("- "):
            step = {"name": None, "run": None, "uses": None, "env": {}, "line": number}
            job["steps"].append(step)
            section = None
            text, indent = text[2:], 8
        if step is None:
            continue

        if indent == 8:
            key, _, value = text.partition(":")
            key, value = key.strip(), value.strip()
            section = None
            if key == "name":
                step["name"] = unquote(value)
            elif key == "uses":
                step["uses"] = value
            elif key == "run":
                if value == "|":
                    step["run"] = []
                    block = (step, "run", 10)
                elif value.startswith((">", "|")):
                    problems.append(
                        f"line {number}: a `run:` scalar of a kind this does not read: {value}"
                    )
                else:
                    step["run"] = [value]
            elif key == "env":
                section = "step-env"
            elif key == "with":
                section = "with"
            elif key in ("id", "if"):
                pass
            else:
                problems.append(f"line {number}: a step key this does not read: {key}")
            continue
        if indent == 10 and section == "step-env":
            key, _, value = text.partition(":")
            step["env"][key.strip()] = unquote(value)
            continue
        if indent >= 10 and section == "with":
            continue
        # Anything else under a job is its `runs-on`, `strategy` and the like, which carry
        # no command.
    return jobs, problems


def commands(run_lines):
    """The commands a `run:` holds: comment and blank lines out, continuations joined."""
    out, pending = [], ""
    for line in run_lines:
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


def main(argv):
    if len(argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    jobs, problems = read_workflow(argv[1])

    gates, labels, needles, pinned_env = [], [], [], []
    for line in open(argv[2], encoding="utf-8").read().splitlines():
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

    steps, actions = [], {}
    for job_name, job in jobs.items():
        for step in job["steps"]:
            if step["uses"]:
                action, _, version = step["uses"].partition("@")
                actions.setdefault(action, set()).add(version)
            if step["run"] is None:
                continue
            if step["name"] is None:
                # A `run:` with no name is a command this cannot account for by name,
                # which is exactly what it must not pass over.
                problems.append(f"line {step['line']}: a `run:` step in {job_name} has no name")
                continue
            steps.append((job_name, job, step))

    seen = {step["name"] for _, _, step in steps}
    known = set(MIRRORED) | set(NOT_APPLICABLE)
    print(f"    distinct run: steps in ci.yml ... {len(seen)}")
    print(f"    mirrored here ................... {len(set(MIRRORED) & seen)}")
    print(f"    not applicable locally .......... {len(set(NOT_APPLICABLE) & seen)}")

    for action in sorted(set(actions) - set(ACTIONS)):
        problems.append(f"UNKNOWN ACTION: ci.yml runs {action!r}, which nothing here has read")
    for action, versions in sorted(actions.items()):
        for version in sorted(versions - {ACTIONS.get(action)}):
            if action in ACTIONS:
                problems.append(
                    f"ACTION VERSION: ci.yml runs {action}@{version}; "
                    f"{ACTIONS[action]} is the one acknowledged here"
                )
    for name in sorted(seen - known):
        problems.append(f"UNCOVERED: ci.yml runs {name!r}; preflight does not mirror it")
    for name in sorted(known - seen):
        problems.append(f"STALE: preflight names {name!r}; ci.yml does not run it")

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
            for key, value in sorted(step_env.items()):
                if effective.get(key) != value:
                    problems.append(
                        f"ENVIRONMENT: {name!r} runs under {key}={value!r}; the gate "
                        f"{gate_label!r} runs under {effective.get(key)!r}"
                    )
            for key in sorted(BOTH_WAYS & set(effective) - set(step_env)):
                problems.append(
                    f"ENVIRONMENT: the gate {gate_label!r} runs under {key}="
                    f"{effective[key]!r}; {name!r} sets none"
                )
            for key in sorted(set(given) - set(step_env) - LOCAL_ONLY):
                problems.append(
                    f"ENVIRONMENT: the gate {gate_label!r} is given {key}; {name!r} is not"
                )
        for left in unmatched:
            problems.append(f"COMMAND: {name!r} runs {shlex.join(left)!r}; no gate here does")
    print(f"    commands compared ............... {compared}")

    by_name = {}
    for _, _, step in steps:
        by_name.setdefault(step["name"], []).append("\n".join(step["run"]))
    for name, needle in needles:
        bodies = by_name.get(name)
        if bodies is None:
            problems.append(f"PIN: no step named {name!r} to hold {needle!r}")
        elif not any(needle in body for body in bodies):
            problems.append(f"PIN: {name!r} does not state {needle!r}, which this run asserts")
    for key, value in pinned_env:
        stated = {job["env"][key] for job in jobs.values() if key in job["env"]}
        if stated != {value}:
            problems.append(
                f"PIN: ci.yml gives {key} as {sorted(stated) or 'nothing'}; this run pins {value!r}"
            )
    print(f"    pins compared ................... {len(needles) + len(pinned_env)}")

    for problem in problems:
        print(f"    {problem}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
