#!/usr/bin/env python3
"""Hold what the guide says of building an image from a tree on a Mac.

The guide tells a reader on a Mac to put the tree in an archive with the system's `tar` and
give the archive to `format --from-tar`. It says three things of that, and this holds each on
the system they are said of:

  * The `tar` of macOS adds a member of its own beside a file that has an extended attribute,
    under the file's name with `._` before it. The run makes such a file and such an archive,
    and fails where the archive has no such member, so what follows is held on a tree that
    shows it.
  * With `--no-mac-metadata` the archive has the tree's own members and no other.
  * `format` writes each member of an archive as the file it is. An image built from the
    archive with the added members has them as files, and an image of each family built from
    the archive without them reads back as the tree.

It prints the version of the `tar` it ran and each archive's members, so a run's log is a record
of what that release of macOS does.

    macos-archive.py
"""

import pathlib
import platform
import subprocess
import sys
import tarfile
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
PROGRAM = "ferrosys"

# How an image of each family is formatted: every identifier it is given, and for the two
# families that record one time to two seconds, the loss of the rest.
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

# The archive is owned as a build's root is, whoever runs this.
OWNED = ["--uid", "0", "--gid", "0", "--uname", "root", "--gname", "wheel"]


def fail(why):
    print(f"macos-archive: {why}", file=sys.stderr)
    sys.exit(1)


def run(argv, **given):
    done = subprocess.run([str(word) for word in argv], capture_output=True, **given)
    if done.returncode != 0:
        sys.stderr.write(done.stdout.decode(errors="replace"))
        sys.stderr.write(done.stderr.decode(errors="replace"))
        fail(f"`{' '.join(str(word) for word in argv)}` exited with {done.returncode}")
    return done.stdout


def members(archive):
    """What an archive holds, by name without a leading `./`: a file's bytes, and nothing for
    a directory."""
    out = {}
    with tarfile.open(archive) as tar:
        for member in tar:
            name = member.name.removeprefix("./").rstrip("/")
            if name in ("", "."):
                continue
            if member.isfile():
                out[name] = tar.extractfile(member).read()
            elif member.isdir():
                out[name] = None
            else:
                fail(f"{archive.name} holds {member.name}, which is no file or directory")
    return out


def tree(top):
    return {
        str(path.relative_to(top)): path.read_bytes() if path.is_file() else None
        for path in top.rglob("*")
    }


def added(names):
    """The members among `names` that the `tar` of macOS adds for a file's metadata."""
    return sorted(name for name in names if pathlib.PurePosixPath(name).name.startswith("._"))


def main():
    if platform.system() != "Darwin":
        fail("this holds what the tar of macOS writes, and runs on a Mac")
    print(f"macos-archive: macOS {platform.mac_ver()[0]} on {platform.machine()}")
    print(f"macos-archive: {run(['tar', '--version']).decode().splitlines()[0]}")

    run(["cargo", "build", "--locked", "--profile", "ci", "-p", "ferrosys-cli"], cwd=ROOT)
    program = ROOT / "target" / "ci" / PROGRAM

    with tempfile.TemporaryDirectory() as scratch:
        scratch = pathlib.Path(scratch)
        source = scratch / "rootfs"
        (source / "folder").mkdir(parents=True)
        (source / "empty").write_bytes(b"")
        (source / "noted").write_bytes(b"a file with an extended attribute\n")
        (source / "folder" / "large").write_bytes(bytes(at * 31 % 251 for at in range(300_000)))
        for path in [source, *source.rglob("*")]:
            path.chmod(0o755 if path.is_dir() else 0o644)
        run(["xattr", "-w", "com.example.note", "kept beside the file", source / "noted"])
        held = tree(source)

        plain, marked = scratch / "plain.tar", scratch / "marked.tar"
        run(["tar", "--no-mac-metadata", *OWNED, "-cf", plain, "-C", source, "."])
        run(["tar", *OWNED, "-cf", marked, "-C", source, "."])
        for archive in (plain, marked):
            print(f"macos-archive: {archive.name} holds {sorted(members(archive))}")

        beside = added(members(marked))
        if not beside:
            fail("the tar of macOS added no member for a file with an extended attribute, "
                 "so nothing here shows what --no-mac-metadata leaves out")
        if added(members(plain)):
            fail(f"with --no-mac-metadata the archive still holds {added(members(plain))}")
        if members(plain) != held:
            fail("with --no-mac-metadata the archive is not the tree")

        # Each member is written as the file it is, an added one too.
        image, back = scratch / "marked.img", scratch / "marked.back.tar"
        run([program, "format", "-t", "ext4", "--size", "256M", *FAMILIES["ext4"],
             "--from-tar", marked, image])
        run([program, "extract", image, "--to-tar", back])
        if added(members(back)) != beside:
            fail(f"an image built from {marked.name} holds {added(members(back))} of {beside}")

        for family, options in FAMILIES.items():
            image, back = scratch / f"{family}.img", scratch / f"{family}.back.tar"
            run([program, "format", "-t", family, "--size", "256M", *options,
                 "--from-tar", plain, image])
            named = run([program, "detect", image]).decode().split()
            if named[:1] != [family]:
                fail(f"the program names its own {family} image {named}")
            run([program, "extract", image, "--to-tar", back])
            if members(back) != held:
                fail(f"the tree read back from {family} is not the one archived")
        print(f"macos-archive: an archive of the tree builds each of {len(FAMILIES)} families, "
              f"and each of {beside}, which tar added, is a file of its own")


if __name__ == "__main__":
    main()
