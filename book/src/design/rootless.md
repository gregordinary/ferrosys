# Rootless and cross-platform

`ferrosys` treats a filesystem image as ordinary data, whichever family it belongs to. It builds
and parses the bytes directly, in your own process, over any byte stream, which makes it
rootless and portable:

- **In userspace.** The image is a value in memory or a stream on disk, and your process does all
  the work on it. The bytes are the whole interface.
- **Unprivileged.** It works on ordinary bytes, so an ordinary user account is enough.
- **Self-contained.** It is pure Rust throughout, so it builds and ships as one Rust dependency.

The code that reads and writes bytes is the same on every platform. It builds and reads images on
Linux, macOS, Windows, and the BSDs, and it works the same where mounting is unavailable.

The host kernel doesn't need a driver for the filesystem either, whichever family it is. An ext4
root filesystem works that way, and so does a FAT32 boot partition or an exFAT card image. You can
also write and read a btrfs volume with subvolumes, or an APFS container.

## The `dir` feature

The `dir` feature is the one exception, and it is available on Linux. It walks a directory tree on
your machine, so it has to read that host's inode metadata and extended attributes. A portable
byte-level format can't abstract over those. The rest is the same code everywhere: the formatter,
the reader, the scan, and the archive source and sink.

An unprivileged build can't make root the owner of the files it stages, so the tree on disk records
your own user and group ids. To give the image the ownership you want, use `DirectorySource::owner`,
or `format --owner 0:0` on the command line. Both work unprivileged.
