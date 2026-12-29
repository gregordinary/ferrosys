#!/usr/bin/env python3
"""Build the static x86-64 Linux program, hold it to what a release says of it, and pack it.

    static-build.py [--release TAG --out DIR]

What a run holds:

  * The program needs nothing of the machine it runs on: it is x86-64, it names no
    interpreter, and it asks for no shared library.
  * Its bytes do not depend on the directory it is built in. It is built twice, from two
    directories with two cargo homes, and the digests are compared.
  * It works. The program from the packed archive formats, detects and reads back an image of
    each family. That takes an x86-64 Linux machine, and a run on another says that it did not.
  * The archive has the license of everything in the program. What was compiled is read from
    the build itself and held to `cargo tree`, and a crate that ships no license file fails the
    run. The standard library, musl and the unwinder are in the program too, and in no
    dependency tree, so their notices are gathered by name.

The linker is the one Rust ships, so neither the build nor its bytes depend on the machine's C
compiler, and a machine of another architecture builds the program as well. The compiler for that
architecture gives other bytes, so a digest is compared between machines of one architecture. A
release is built on x86-64 Linux, where its program is run too.
"""

import argparse
import gzip
import hashlib
import io
import json
import os
import platform
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TARGET = "x86_64-unknown-linux-musl"
PACKAGE = "ferrosys-cli"
PROGRAM = "ferrosys"

# The musl release the pinned toolchain links, whose notice is beside this file. A toolchain
# that moves to another release fails the run, so the notice is read again with it.
MUSL = "1.2.5"

# What names a license file at the top of a crate.
NOTICE = re.compile(r"^(LICEN[CS]E|COPYING|COPYRIGHT|NOTICE|THIRD-PARTY|UNLICENSE)", re.I)


def fail(why):
    sys.exit(f"static build: {why}")


def run(argv, **given):
    """A command's standard output, or the end of the run with what it said."""
    argv = [str(word) for word in argv]
    done = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, **given)
    if done.returncode != 0:
        sys.stderr.write(done.stderr.decode(errors="replace"))
        fail(f"exit {done.returncode} from {' '.join(argv)}")
    return done.stdout


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def build(source, home, target_dir):
    """Build the program from `source` with the cargo home `home`: its path, and the messages
    cargo gave of what it compiled."""
    flags = [
        "-Clinker=rust-lld",
        "-Clink-self-contained=yes",
        f"--remap-path-prefix={source}=/ferrosys",
        f"--remap-path-prefix={home}=/cargo",
    ]
    env = dict(os.environ, CARGO_HOME=str(home), CARGO_TARGET_DIR=str(target_dir))
    env.pop("RUSTFLAGS", None)
    # Flags a path with a space in it goes through whole.
    env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join(flags)
    out = run(
        ["cargo", "build", "--release", "--locked", "--target", TARGET, "-p", PACKAGE,
         "--message-format=json-render-diagnostics"],
        cwd=source, env=env,
    )
    messages = [json.loads(line) for line in out.splitlines()]
    return target_dir / TARGET / "release" / PROGRAM, messages


def copy_source(dest):
    """What the build reads, as the tree has it: the manifests, the lockfile and the crates."""
    listed = run(
        ["git", "ls-files", "-z", "-co", "--exclude-standard", "--", "Cargo.toml", "Cargo.lock",
         "rust-toolchain.toml", "LICENSE-*", "THIRD-PARTY-NOTICES", "crates"], cwd=ROOT,
    )
    for name in listed.decode().split("\0"):
        if name and (ROOT / name).exists():
            (dest / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / name, dest / name, follow_symlinks=False)


def check_static(program):
    """Hold the program to needing nothing of the machine, by its ELF headers."""
    data = program.read_bytes()
    if data[:6] != b"\x7fELF\x02\x01":
        fail("the program is no 64-bit little-endian ELF")
    machine, = struct.unpack_from("<H", data, 18)
    if machine != 62:
        fail(f"the program is for machine {machine}, and x86-64 is 62")
    phoff, = struct.unpack_from("<Q", data, 32)
    phentsize, phnum = struct.unpack_from("<HH", data, 54)
    for at in range(phoff, phoff + phentsize * phnum, phentsize):
        kind, _, offset, _, _, size = struct.unpack_from("<IIQQQQ", data, at)
        if kind == 3:
            fail(f"the program names an interpreter: {data[offset:offset + size]!r}")
        if kind == 2:
            for entry in range(offset, offset + size, 16):
                tag, _ = struct.unpack_from("<QQ", data, entry)
                if tag == 0:
                    break
                if tag == 1:
                    fail("the program asks for a shared library")


def compiled(messages):
    """The crates in the program, as `(name, version)` to the directory of each: what cargo
    compiled for the target. A procedural macro is compiled for the host and is not in it."""
    metadata = json.loads(run(
        ["cargo", "metadata", "--locked", "--format-version=1", "--filter-platform", TARGET],
        cwd=ROOT,
    ))
    packages = {package["id"]: package for package in metadata["packages"]}
    found = {}
    for message in messages:
        if message["reason"] != "compiler-artifact":
            continue
        if not any(f"/{TARGET}/" in name for name in message["filenames"]):
            continue
        package = packages[message["package_id"]]
        found[package["name"], package["version"]] = package
    listed = run(
        ["cargo", "tree", "--locked", "-p", PACKAGE, "--target", TARGET, "--prefix", "none",
         "-e", "normal,no-proc-macro", "--format", "{p}"], cwd=ROOT,
    ).decode()
    tree = {(line.split()[0], line.split()[1][1:]) for line in listed.splitlines() if line}
    if tree != set(found):
        fail(f"cargo compiled and cargo tree lists different crates: {sorted(tree ^ set(found))}")
    return found


def notices(crates):
    """The license files of everything in the program, by the path each has in the archive."""
    out, rows = {}, []
    for (name, version), package in sorted(crates.items()):
        top = Path(package["manifest_path"]).parent
        files = sorted(path for path in top.iterdir() if NOTICE.match(path.name) and path.is_file())
        if not files:
            fail(f"{name} {version} ships no license file")
        for path in files:
            out[f"licenses/{name}-{version}/{path.name}"] = path.read_bytes()
        rows.append((f"{name} {version}", package["license"], f"{name}-{version}"))

    sysroot = Path(run(["rustc", "--print", "sysroot"], cwd=ROOT).decode().strip())
    release = run(["rustc", "--version"], cwd=ROOT).decode().split()[1]
    docs = sysroot / "share" / "doc" / "rust"
    for name in ("COPYRIGHT-library.html", "licenses/Apache-2.0.txt", "licenses/LLVM-exception.txt"):
        if not (docs / name).is_file():
            fail(f"the toolchain has no {name}, which the program's notices need")
    standard = f"rust-{release}"
    out[f"licenses/{standard}/COPYRIGHT-library.html"] = \
        (docs / "COPYRIGHT-library.html").read_bytes()
    rows.append((f"The Rust standard library {release}",
                 "MIT OR Apache-2.0, and the terms the notice gives for some parts", standard))

    linked = sysroot / "lib" / "rustlib" / TARGET / "lib" / "self-contained"
    if b"\0" + MUSL.encode() + b"\0" not in (linked / "libc.a").read_bytes():
        fail(f"the toolchain links a musl that is not {MUSL}: read the notice of the one it does")
    out[f"licenses/musl-{MUSL}/COPYRIGHT"] = (ROOT / "ci/static-notices" / f"musl-{MUSL}").read_bytes()
    rows.append((f"musl {MUSL}", "MIT", f"musl-{MUSL}"))
    unwinder = f"libunwind-rust-{release}"
    for name in ("Apache-2.0.txt", "LLVM-exception.txt"):
        out[f"licenses/{unwinder}/{name}"] = (docs / "licenses" / name).read_bytes()
    rows.append((f"LLVM's libunwind, as Rust {release} builds it", "Apache-2.0 WITH LLVM-exception",
                 unwinder))

    index = ["What is in the ferrosys program, under which license, and where its text is.\n\n"]
    index += [f"{what}\n    {terms}\n    {where}/\n" for what, terms, where in rows]
    out["licenses/README.txt"] = "".join(index).encode()
    return out


def pack(dest, top, program, notes):
    """Write the archive: the same tree gives the same tar, whoever packs it and when."""
    entries = {PROGRAM: program.read_bytes(), **notes}
    for name in ("README.md", "LICENSE-MIT", "LICENSE-APACHE", "LICENSE-UNICODE",
                 "THIRD-PARTY-NOTICES"):
        entries[name] = (ROOT / "crates" / PACKAGE / name).read_bytes()
    when = int(run(["git", "log", "-1", "--format=%ct"], cwd=ROOT))
    with open(dest, "wb") as file, \
            gzip.GzipFile("", "wb", 9, file, mtime=0) as packed, \
            tarfile.open(fileobj=packed, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for name, data in sorted(entries.items()):
            info = tarfile.TarInfo(f"{top}/{name}")
            info.size, info.mtime = len(data), when
            info.mode = 0o755 if name == PROGRAM else 0o644
            tar.addfile(info, io.BytesIO(data))


# How an image of each family is formatted: every identifier it is given.
UUID = "00000000-0000-4000-8000-00000000000"
LOSS = ["--accept-loss", "change-time,time-precision"]
FAMILIES = {
    "ext4": ["--time", "1700000000", "--uuid", UUID + "1"],
    "fat32": ["--time", "1700000000", "--volume-id", "1A2B3C4D", *LOSS],
    "exfat": ["--volume-serial", "1A2B3C4D", *LOSS],
    "btrfs": ["--time", "1700000000", "--fsid", UUID + "1"],
    "apfs": ["--time", "1700000000", "--container-uuid", UUID + "1",
             "--volume", UUID + "2:data"],
}


def contents(top):
    return {
        str(path.relative_to(top)): path.read_bytes() if path.is_file() else None
        for path in top.rglob("*")
    }


def use(archive, top, version, scratch):
    """Unpack the archive and run the program in it over an image of each family."""
    with tarfile.open(archive) as tar:
        tar.extractall(scratch, filter="data")
    program = scratch / top / PROGRAM
    said = run([program, "--version"]).decode().strip()
    if said != f"{PROGRAM} {version}":
        fail(f"the program calls itself {said!r}")
    source = scratch / "source"
    (source / "folder").mkdir(parents=True)
    (source / "empty").write_bytes(b"")
    (source / "folder" / "large").write_bytes(bytes(at * 31 % 251 for at in range(300_000)))
    for path in [source, *source.rglob("*")]:
        path.chmod(0o755 if path.is_dir() else 0o644)
    for family, options in FAMILIES.items():
        image, tree = scratch / f"{family}.img", scratch / f"{family}.tree"
        run([program, "format", "-t", family, "--size", "256M", "--owner", "0:0", *options,
             "--from-dir", source, image])
        named = run([program, "detect", image]).decode().split()
        if named[:1] != [family]:
            fail(f"the program names its own {family} image {named}")
        run([program, "extract", image, "--skip-privileged", "--to-dir", tree])
        if contents(tree) != contents(source):
            fail(f"the tree read back from {family} is not the one written")


def release_notes(version, digest):
    """The changelog's section for `version`, one line a paragraph, since a release page keeps
    each line break, and the program's digest after it."""
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    section = re.search(
        rf"^## \[{re.escape(version)}\][^\n]*\n(.*?)(?=^## \[|^\[[^\]\n]+\]: |\Z)", changelog,
        re.M | re.S,
    )
    if not section or not section.group(1).strip():
        fail(f"the changelog has no section for {version}")
    lines, fenced = [], False
    for line in section.group(1).strip().split("\n"):
        fence = line.lstrip().startswith("```")
        opens = re.match(r"\s*([-*+] |\d+\. |#|\||>)", line)
        joins = lines and lines[-1].strip() and not lines[-1].startswith("#")
        if line.strip() and joins and not (fenced or fence or opens) and not lines[-1].endswith("```"):
            lines[-1] += " " + line.strip()
        else:
            lines.append(line)
        fenced ^= fence
    return "\n".join(lines) + (
        f"\n\n### The static program\n\n`ferrosys-{version}-{TARGET}.tar.gz` holds the `ferrosys` "
        f"command for 64-bit x86 Linux, with nothing to install beside it. The SHA-256 of the "
        f"program itself is `{digest}`. On 64-bit x86 Linux, `ci/static-build.sh` builds "
        f"the same bytes from this version's source.\n"
    )


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--release", metavar="TAG")
    parser.add_argument("--out", metavar="DIR", type=Path)
    given = parser.parse_args()
    if (given.release is None) != (given.out is None):
        parser.error("--release and --out are given together")

    manifest = (ROOT / "Cargo.toml").read_text(encoding="utf-8")
    version = re.search(r'^version = "([^"]+)"', manifest, re.M).group(1)
    if given.release and given.release != f"v{version}":
        fail(f"the tag is {given.release}, and the version here is {version}")
    native = (platform.system(), platform.machine()) == ("Linux", "x86_64")
    if given.release and not native:
        fail(f"a release is built on x86-64 Linux, where its program is run, and this machine is "
             f"{platform.system()} {platform.machine()}")

    base = Path(os.environ.get("CARGO_TARGET_DIR") or ROOT / "target").absolute() / "static"
    home = Path(os.environ.get("CARGO_HOME") or Path.home() / ".cargo").absolute()
    base.mkdir(parents=True, exist_ok=True)
    installed = run(["rustup", "target", "list", "--installed"], cwd=ROOT).decode().split()
    if TARGET not in installed:
        run(["rustup", "target", "add", TARGET], cwd=ROOT)

    program, messages = build(ROOT, home, base)
    check_static(program)
    digest = sha256(program)

    with tempfile.TemporaryDirectory(prefix="ferrosys static ") as name:
        # The second build shares the sources cargo downloaded, under another path.
        other = Path(name).resolve()
        (other / "home").mkdir()
        (other / "home" / "registry").symlink_to(home / "registry")
        (other / "source").mkdir()
        copy_source(other / "source")
        again, _ = build(other / "source", other / "home", other / "target")
        if sha256(again) != digest:
            fail(f"two builds differ: {digest} here, and {sha256(again)} from another directory")

    top = f"{PROGRAM}-{version}-{TARGET}"
    crates = compiled(messages)
    archive = base / f"{top}.tar.gz"
    pack(archive, top, program, notices(crates))
    if native:
        with tempfile.TemporaryDirectory(prefix="ferrosys static ") as name:
            use(archive, top, version, Path(name))
        ran = f"it wrote and read back {len(FAMILIES)} families"
    else:
        ran = f"it was not run, since this machine is {platform.system()} {platform.machine()}"

    if given.out:
        given.out.mkdir(parents=True, exist_ok=True)
        shutil.copy2(archive, given.out / archive.name)
        (given.out / "SHA256SUMS").write_text(f"{sha256(archive)}  {archive.name}\n")
        (given.out / "NOTES.md").write_text(release_notes(version, digest), encoding="utf-8")
    print(f"static build: {program.stat().st_size} bytes, sha256 {digest}")
    print(f"static build: two builds agree, {ran}")
    print(f"static build: {archive}, with the licenses of {len(crates)} crates, the standard "
          f"library, musl and the unwinder")


if __name__ == "__main__":
    main()
