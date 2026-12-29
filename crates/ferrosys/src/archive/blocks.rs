//! The tar block layer: framing a tar stream into members and parsing the PAX
//! extended-header records that decorate them.
//!
//! Framing walks the stream once, front to back, in one of two modes. [`read_members`]
//! is eager: it reads each member's body as owned bytes, so no seeking is required and
//! the peak memory is the sum of the members' bodies rather than the archive's size.
//! [`read_members_seeking`] instead records where each body lies and seeks past it,
//! which needs a seekable source and leaves the peak memory to the members' headers and
//! records, whatever their files hold.
//!
//! A tar stream is a sequence of 512-byte blocks. Each member is one header block
//! followed by its body padded up to a block boundary. A file's member has a body; a
//! directory's, a link's, a device node's and a FIFO's is its header alone, whatever
//! its size field holds. Four header types carry no
//! file of their own and instead decorate the member that follows: `x` (PAX records
//! for the next member), `g` (archive-wide PAX defaults), `L` (a long path) and `K`
//! (a long link target). A fifth, `V` (a GNU volume label), names the archive
//! itself and decorates nothing. [`read_members`] consumes all five and yields only
//! the members that describe a file, each already carrying the decoration that
//! applied to it.
//!
//! PAX records are parsed length-prefix-first: a record is `LEN KEY=VALUE\n` where
//! `LEN` is the decimal byte length of the whole record including the digits, the
//! space and the trailing newline. The length is what delimits a record, so a value
//! may contain any byte — a newline included, which a binary `system.posix_acl_*`
//! attribute naming user or group 10 routinely does.

use std::io::{BufReader, Read, Seek, SeekFrom};

use tar::{EntryType, Header};

use super::ArchiveError;

/// The size of a tar block. Every header is one block and every body is padded to a
/// multiple of one.
const BLOCK: usize = 512;

/// The most bytes of an archive one read takes in while its members are framed.
const HEADER_WINDOW: usize = 32 * 1024;

/// The byte range a tar header's checksum field occupies, which is summed as eight
/// spaces when the checksum is computed.
const CKSUM_FIELD: std::ops::Range<usize> = 148..156;

/// One PAX extended-header record, as two runs of its header's bytes.
pub(super) struct PaxRecord<'a> {
    /// The record key, e.g. `mtime` or `SCHILY.xattr.user.comment`.
    pub key: &'a [u8],
    /// The record value, verbatim. Any byte may appear here, including a newline.
    pub value: &'a [u8],
}

/// The records of one PAX extended header, held as the header's own body.
///
/// A record may be five bytes, so a header holds as many records as a fifth of its length,
/// and a list of them held one by one costs many times the bytes the archive spent. Held as
/// the body and framed again when read, a member's records cost what its header did.
#[derive(Default)]
pub(super) struct PaxRecords {
    /// The body, every record of which was framed when it was taken.
    body: Vec<u8>,
}

impl PaxRecords {
    /// Hold `body` as records, each one framed as the format frames a record.
    ///
    /// # Errors
    ///
    /// [`ArchiveError::Malformed`] for a record that is not `LEN KEY=VALUE\n`.
    fn parse(body: Vec<u8>) -> Result<Self, ArchiveError> {
        let mut rest = &body[..];
        while let Some((_, after)) = next_record(rest)? {
            rest = after;
        }
        Ok(Self { body })
    }

    /// Each record, in archive order.
    pub fn iter(&self) -> impl Iterator<Item = PaxRecord<'_>> {
        let mut rest = &self.body[..];
        std::iter::from_fn(move || {
            // Every record was framed when the body was taken, so none fails to frame here.
            let (record, after) = next_record(rest).ok()??;
            rest = after;
            Some(record)
        })
    }
}

/// One archive member that describes a file, with everything that decorates it
/// already resolved.
pub(super) struct Member {
    /// The member's own header block, exactly as the archive stores it. Field
    /// accessors read the archive's bytes, never a value folded in from a PAX
    /// record, so a record and its header field stay distinguishable.
    pub header: Header,
    /// The member's path: the `L` long name or the PAX `path` record, which agree where it
    /// has both, else the header's name (with its `ustar` prefix joined).
    pub path: Vec<u8>,
    /// The link target for a symlink or hard link: the `K` long link or the PAX `linkpath`
    /// record, which agree where it has both, else the header's link name.
    pub link: Option<Vec<u8>>,
    /// The PAX records that apply to this member, in archive order.
    pub records: PaxRecords,
    /// The member's body: its bytes, or where to find them in a seekable archive.
    pub body: MemberBody,
}

/// A member's body, either read or located.
///
/// The eager parser reads every body; the seeking one records where each lies and moves
/// on, which is what lets a whole archive's file contents stay on disk until each is
/// placed.
pub(super) enum MemberBody {
    /// The bytes, read while parsing.
    Bytes(Vec<u8>),
    /// Where the bytes lie in the archive, which was verified to hold them.
    Range {
        /// Byte offset of the body within the archive file.
        offset: u64,
        /// Length of the body in bytes.
        len: u64,
    },
}

impl Member {
    /// The value of the last record with `key`, or `None` when the member carries
    /// none. A repeated key takes its last value, the rule POSIX gives for a record
    /// appearing more than once in one header.
    fn record(&self, key: &[u8]) -> Option<&[u8]> {
        self.records
            .iter()
            .filter(|r| r.key == key)
            .last()
            .map(|r| r.value)
    }
}

/// Frame `reader` into the members that describe files.
///
/// # Errors
///
/// An [`ArchiveError::Malformed`] if the block structure, a header checksum or a
/// PAX record body cannot be read, and [`ArchiveError::Io`] if the stream fails.
pub(super) fn read_members<R: Read>(reader: R) -> Result<Vec<Member>, ArchiveError> {
    read_members_with(reader, |r, size| Ok(MemberBody::Bytes(read_body(r, size)?)))
}

/// Parse an archive from a seekable source, recording where each member's body lies
/// rather than reading it.
///
/// The archive is checked to actually hold every body it declares, so a range handed back
/// here names bytes that were present at parse time — a truncated archive fails now, not
/// when a file is placed.
pub(super) fn read_members_seeking<R: Read + Seek>(
    mut reader: R,
) -> Result<Vec<Member>, ArchiveError> {
    let end = reader.seek(SeekFrom::End(0))?;
    reader.seek(SeekFrom::Start(0))?;
    // One read of the archive takes in the headers of a run of small members, and a step that
    // stays inside what was read keeps it.
    let reader = BufReader::with_capacity(HEADER_WINDOW, reader);
    read_members_with(reader, move |r, size| {
        let offset = r.stream_position()?;
        // Bodies are padded to a whole block, and the padding is part of the framing:
        // skipping only the body would read the next header from the wrong offset.
        //
        // Both steps are checked. A PAX `size` record carries a full `u64`, so rounding
        // one near the top of the range up to a block is not representable — and a
        // wrapped round-up would name a body of zero padded bytes, passing the bound
        // below that exists to reject exactly this member.
        let step = size
            .checked_next_multiple_of(BLOCK as u64)
            .filter(|&padded| offset.checked_add(padded).is_some_and(|next| next <= end))
            .and_then(|padded| i64::try_from(padded).ok())
            .ok_or(ENDS_IN_A_BODY)?;
        r.seek_relative(step)?;
        Ok(MemberBody::Range { offset, len: size })
    })
}

fn read_members_with<R: Read>(
    mut reader: R,
    mut take_body: impl FnMut(&mut R, u64) -> Result<MemberBody, ArchiveError>,
) -> Result<Vec<Member>, ArchiveError> {
    let mut members = Vec::new();
    // The decoration accumulated for the member that comes next. A `g` header does
    // not consume it: PAX assigns an `x` header to the next member that carries a
    // file, and the extension headers between are transparent.
    let mut records = PaxRecords::default();
    let mut long_path: Option<Vec<u8>> = None;
    let mut long_link: Option<Vec<u8>> = None;
    let mut first_block = true;

    while let Some(block) = read_block(&mut reader)? {
        // A zero block is the end-of-archive marker. The trailing blocks after it
        // are padding and are not read.
        if block.iter().all(|&b| b == 0) {
            break;
        }
        if let Err(e) = verify_cksum(&block) {
            // The head of the stream is where a compressed archive is recognizable, and the
            // first block failing its checksum is what a compressed one looks like from
            // here. Later blocks are past any wrapper's header, so a failure there is
            // corruption and is reported as such.
            if first_block && let Some(format) = compression(&block) {
                return Err(ArchiveError::Compressed { format });
            }
            return Err(e);
        }
        first_block = false;
        let header = Header::from_byte_slice(&block);
        let stored = header.entry_size().map_err(|_| ArchiveError::Malformed {
            reason: "unreadable member size",
        })?;
        match header.entry_type() {
            EntryType::XHeader => {
                records = PaxRecords::parse(read_body(&mut reader, stored)?)?;
            }
            EntryType::GNULongName => {
                long_path = Some(trim_nul(read_body(&mut reader, stored)?));
            }
            EntryType::GNULongLink => {
                long_link = Some(trim_nul(read_body(&mut reader, stored)?));
            }
            // A `g` header carries archive-wide defaults for the members that follow, not
            // a file of its own. This layer resolves per-member records only, so a default
            // is not applied — and a default that *would* have changed a member is refused
            // rather than passed over, because an archive whose ownership or times or
            // attributes are expressed only that way would otherwise convert to a
            // filesystem that does not carry them, with nothing said.
            //
            // A key this parser ignores per-member is ignored here for the same reason and
            // to the same effect, so it passes: every `git archive` tarball opens with a `g`
            // header holding only `comment`, and refusing those would refuse most archives
            // in the world over a record that means nothing to anybody.
            EntryType::XGlobalHeader => {
                for record in PaxRecords::parse(read_body(&mut reader, stored)?)?.iter() {
                    if applies_per_member(record.key) {
                        return Err(ArchiveError::Malformed {
                            reason: "a PAX global header sets a default this parser would \
                                     otherwise read per member, and archive-wide defaults \
                                     are not applied",
                        });
                    }
                }
            }
            // A GNU volume label (`tar --label`) names the archive itself, not a
            // file in it, so it is passed over the way every extractor passes it
            // over. A label carries no body, but a producer that writes one is
            // consumed anyway to keep the framing aligned, and none of it is kept.
            t if t.as_byte() == b'V' => {
                pass_body(&mut reader, stored)?;
            }
            _ => {
                let mut member = Member {
                    header: header.clone(),
                    path: Vec::new(),
                    link: None,
                    records: std::mem::take(&mut records),
                    body: MemberBody::Bytes(Vec::new()),
                };
                member.path = match named(long_path.take(), member.record(b"path"))? {
                    Some(path) => path,
                    None => header.path_bytes().into_owned(),
                };
                member.link = match named(long_link.take(), member.record(b"linkpath"))? {
                    Some(link) => Some(link),
                    None => header.link_name_bytes().map(std::borrow::Cow::into_owned),
                };
                // An old-GNU sparse member ('S') can continue its hole map into
                // further header blocks, so the block after it is not necessarily
                // the next member. Framing past one is not possible, and the model
                // cannot represent a sparse member in any case, so it ends the walk
                // here rather than resynchronizing on whatever follows.
                if header.entry_type() == EntryType::GNUSparse {
                    return Err(ArchiveError::Bad {
                        path: member.path,
                        reason: "old-GNU sparse files are not supported",
                    });
                }
                // A PAX `size` record overrides the header field, which caps out at
                // 8 GiB in its octal form. Reading the header's value for a member
                // that declared a larger one would frame the rest of the archive
                // from the wrong offset.
                let recorded = member
                    .record(b"size")
                    .map(|v| {
                        parse_decimal(v).ok_or(ArchiveError::Malformed {
                            reason: "invalid PAX size record",
                        })
                    })
                    .transpose()?;
                // A directory, a link of either kind, a device node and a FIFO are a header
                // and nothing after it, whatever the header's size field holds: GNU tar 1.35
                // and bsdtar 3.8.9 both read the next header from the block that follows
                // (observed, each of the six types with a size of one and two blocks), and
                // old tar writers put a linked file's length in a hard link's field. A PAX
                // `size` record on one is another matter: GNU tar skips a body of that
                // length, and bsdtar skips one after a hard link and none after the other
                // five (observed). An archive two readers frame two ways has no one meaning,
                // so the record is refused there unless it says zero.
                let size = if holds_no_body(header.entry_type()) {
                    if recorded.is_some_and(|size| size != 0) {
                        return Err(ArchiveError::Bad {
                            path: member.path,
                            reason: "a PAX size record on a member of a type that holds no body",
                        });
                    }
                    0
                } else {
                    recorded.unwrap_or(stored)
                };
                member.body = take_body(&mut reader, size)?;
                members.push(member);
            }
        }
    }
    Ok(members)
}

/// The name a member's decorations give it, the member's own or its link target's: the GNU
/// long name before it or the PAX record, whichever it has.
///
/// One with both says it twice. GNU tar 1.35 takes the record wherever it stands, and bsdtar
/// 3.8.9 takes whichever header comes later (observed), so where the two differ the archive has
/// no one meaning and is refused.
///
/// # Errors
///
/// [`ArchiveError::Bad`] where the two are there and differ.
fn named(long: Option<Vec<u8>>, record: Option<&[u8]>) -> Result<Option<Vec<u8>>, ArchiveError> {
    match (long, record) {
        (Some(long), Some(record)) if long != record => Err(ArchiveError::Bad {
            path: record.to_vec(),
            reason: "a GNU long name and a PAX record name this member differently",
        }),
        (Some(long), _) => Ok(Some(long)),
        (None, record) => Ok(record.map(<[u8]>::to_vec)),
    }
}

/// Whether a member of this type is its header alone: every type but a file's, and but the
/// types this layer consumes or refuses before asking.
const fn holds_no_body(entry: EntryType) -> bool {
    matches!(
        entry,
        EntryType::Directory
            | EntryType::Symlink
            | EntryType::Link
            | EntryType::Char
            | EntryType::Block
            | EntryType::Fifo
    )
}

/// Read the next whole block, or `None` at a clean end of stream.
fn read_block<R: Read>(reader: &mut R) -> Result<Option<[u8; BLOCK]>, ArchiveError> {
    let mut block = [0u8; BLOCK];
    let mut filled = 0;
    while filled < BLOCK {
        match reader.read(&mut block[filled..])? {
            0 => break,
            n => filled += n,
        }
    }
    match filled {
        0 => Ok(None),
        BLOCK => Ok(Some(block)),
        // A stream too short to hold one block is often a compressed archive small enough
        // to fit in one, and its magic says which — a far more useful thing to be told than
        // that tar framing the caller never wrote is incomplete.
        _ => Err(compression(&block[..filled]).map_or(
            ArchiveError::Malformed {
                reason: "archive ends inside a block",
            },
            |format| ArchiveError::Compressed { format },
        )),
    }
}

/// The compression format the bytes at the head of a stream identify, if any.
///
/// A compressed archive is the commonest thing handed to a tar parser by mistake, and every
/// format that wraps one announces itself in its first bytes. The check is made only where a
/// block has already failed to be a tar block, so a valid archive whose first member's name
/// happens to begin with one of these bytes is never mislabelled.
fn compression(head: &[u8]) -> Option<&'static str> {
    const MAGIC: &[(&[u8], &str)] = &[
        (&[0x1f, 0x8b], "gzip"),
        (&[0x28, 0xb5, 0x2f, 0xfd], "zstd"),
        (&[0xfd, b'7', b'z', b'X', b'Z', 0x00], "xz"),
        (b"BZh", "bzip2"),
        (&[0x04, 0x22, 0x4d, 0x18], "lz4"),
        (&[0x5d, 0x00, 0x00], "lzma"),
        (b"\x89LZO", "lzop"),
        (&[0x1f, 0x9d], "compress"),
    ];
    MAGIC
        .iter()
        .find(|(magic, _)| head.starts_with(magic))
        .map(|&(_, format)| format)
}

/// Read a body of `size` bytes and consume the padding up to the next block
/// boundary. The read is bounded by the bytes the stream actually holds, so a
/// header declaring a huge size cannot drive an allocation the archive cannot back.
fn read_body<R: Read>(reader: &mut R, size: u64) -> Result<Vec<u8>, ArchiveError> {
    let mut data = Vec::new();
    reader.by_ref().take(size).read_to_end(&mut data)?;
    if data.len() as u64 != size {
        return Err(ENDS_IN_A_BODY);
    }
    pass(reader, padding(size))?;
    Ok(data)
}

/// Consume a body of `size` bytes and its padding, keeping none of it.
fn pass_body<R: Read>(reader: &mut R, size: u64) -> Result<(), ArchiveError> {
    pass(reader, size)?;
    pass(reader, padding(size))
}

/// The bytes between the end of a body of `size` bytes and the next block boundary.
const fn padding(size: u64) -> u64 {
    (BLOCK as u64 - size % BLOCK as u64) % BLOCK as u64
}

/// Consume exactly `bytes` of the stream.
fn pass<R: Read>(reader: &mut R, bytes: u64) -> Result<(), ArchiveError> {
    let passed = std::io::copy(&mut reader.by_ref().take(bytes), &mut std::io::sink())?;
    if passed != bytes {
        return Err(ENDS_IN_A_BODY);
    }
    Ok(())
}

/// What a stream that ends inside a member's body or its padding is.
const ENDS_IN_A_BODY: ArchiveError = ArchiveError::Malformed {
    reason: "archive ends inside a member body",
};

/// Check a header block's checksum: the unsigned sum of every byte, with the
/// checksum field itself counted as eight spaces.
fn verify_cksum(block: &[u8; BLOCK]) -> Result<(), ArchiveError> {
    let declared = Header::from_byte_slice(block)
        .cksum()
        .map_err(|_| ArchiveError::Malformed {
            reason: "unreadable header checksum",
        })?;
    let sum: u32 = block[..CKSUM_FIELD.start]
        .iter()
        .chain(&block[CKSUM_FIELD.end..])
        .map(|&b| u32::from(b))
        .sum::<u32>()
        + (CKSUM_FIELD.len() as u32) * u32::from(b' ');
    if sum != declared {
        return Err(ArchiveError::Malformed {
            reason: "header checksum mismatch",
        });
    }
    Ok(())
}

/// Whether a PAX keyword is one this parser reads off a member.
///
/// The list is exactly what the per-member record resolution dispatches on, and it is what
/// makes the refusal above precise: a key here, set archive-wide, would have changed every
/// member that followed, and a key not here changes nothing wherever it appears.
fn applies_per_member(key: &[u8]) -> bool {
    matches!(
        key,
        b"path" | b"linkpath" | b"size" | b"uid" | b"gid" | b"atime" | b"ctime" | b"mtime"
    ) || key.starts_with(b"SCHILY.")
        || key.starts_with(b"LIBARCHIVE.xattr.")
        || key.starts_with(b"GNU.sparse.")
}

/// The record an `x` or `g` header body opens with at `rest`, and the bytes after it, or
/// `None` where no record is left.
///
/// Each record is `LEN KEY=VALUE\n`, where `LEN` counts the whole record. The
/// length is what ends a record, so a value carrying a newline — or any other byte
/// — is read intact. Trailing NUL padding some producers append is accepted.
fn next_record(rest: &[u8]) -> Result<Option<(PaxRecord<'_>, &[u8])>, ArchiveError> {
    let malformed = || ArchiveError::Malformed {
        reason: "malformed PAX extended header",
    };
    if rest.iter().all(|&b| b == 0) {
        return Ok(None);
    }
    let space = rest.iter().position(|&b| b == b' ').ok_or_else(malformed)?;
    let len = parse_decimal(&rest[..space]).ok_or_else(malformed)?;
    let len = usize::try_from(len)
        .ok()
        .filter(|&l| l <= rest.len())
        .ok_or_else(malformed)?;
    // The record must hold its own length prefix, the space, a `KEY=VALUE` of at
    // least two bytes, since a value may be empty, and the newline. The lower bound
    // also guarantees the walk advances.
    if len < space + 4 {
        return Err(malformed());
    }
    let record = &rest[..len];
    if record[len - 1] != b'\n' {
        return Err(malformed());
    }
    let pair = &record[space + 1..len - 1];
    let equals = pair.iter().position(|&b| b == b'=').ok_or_else(malformed)?;
    if equals == 0 {
        return Err(malformed());
    }
    let record = PaxRecord {
        key: &pair[..equals],
        value: &pair[equals + 1..],
    };
    Ok(Some((record, &rest[len..])))
}

/// Parse an unsigned decimal ASCII number, rejecting an empty or non-digit token.
fn parse_decimal(text: &[u8]) -> Option<u64> {
    if text.is_empty() || !text.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(text).ok()?.parse().ok()
}

/// Drop the terminating NUL a `L`/`K` body carries.
fn trim_nul(mut body: Vec<u8>) -> Vec<u8> {
    if body.last() == Some(&0) {
        body.pop();
    }
    body
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_are_delimited_by_length_not_newline() {
        // A binary POSIX ACL naming user 10 embeds `0A` — a newline — in its value.
        // Splitting the body on newlines would cut this record in half; the length
        // prefix reads it intact.
        let value = b"\x02\x00\x00\x00\x01\x00\x06\x00\x0a\x00\x00\x00";
        let key = b"SCHILY.xattr.system.posix_acl_access";
        let payload_len = key.len() + 1 + value.len() + 1;
        // The length field counts itself, and 2 digits is stable for this size.
        let len = payload_len + 2 + 1;
        let mut body = format!("{len} ").into_bytes();
        body.extend_from_slice(key);
        body.push(b'=');
        body.extend_from_slice(value);
        body.push(b'\n');

        let records = PaxRecords::parse(body).unwrap();
        let records: Vec<_> = records.iter().collect();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].key, key);
        assert_eq!(records[0].value, value);
    }

    #[test]
    fn a_record_may_hold_a_key_of_one_byte_and_no_value() {
        // The shortest record there is. The format gives an empty value a meaning of its own,
        // that the field it names is deleted, so a producer may write one under any key.
        let records = PaxRecords::parse(b"5 a=\n6 b=x\n5 c=\n".to_vec()).unwrap();
        let pairs: Vec<_> = records.iter().map(|r| (r.key, r.value)).collect();
        assert_eq!(
            pairs,
            [
                (&b"a"[..], &b""[..]),
                (&b"b"[..], &b"x"[..]),
                (&b"c"[..], &b""[..])
            ]
        );
        for short in [&b"4 =\n"[..], b"4 a\n", b"3 =\n", b"2 \n", b"1 ", b"0 a=\n"] {
            assert!(PaxRecords::parse(short.to_vec()).is_err(), "{short:?}");
        }
    }

    #[test]
    fn a_headers_records_are_held_as_the_bytes_the_header_spent_on_them() {
        // A header of the shortest records there are, 200,000 of them under one key and one
        // under another: what is held is the body, and each is read out of it in order, the
        // last value of a repeated key the one a member takes.
        let mut body = b"5 z=\n".to_vec();
        for i in 0..200_000u32 {
            body.extend_from_slice(format!("6 a={}\n", i % 10).as_bytes());
        }
        // Padding some producers append after the last record.
        body.extend_from_slice(&[0; 7]);
        let records = PaxRecords::parse(body.clone()).unwrap();
        assert_eq!(records.body, body);
        assert_eq!(records.iter().count(), 200_001);
        let member = Member {
            header: Header::new_ustar(),
            path: Vec::new(),
            link: None,
            records,
            body: MemberBody::Bytes(Vec::new()),
        };
        assert_eq!(member.record(b"a"), Some(&b"9"[..]));
        assert_eq!(member.record(b"z"), Some(&b""[..]));
        assert_eq!(member.record(b"b"), None);
    }

    #[test]
    fn a_volume_label_with_a_body_is_framed_past_it() {
        // A label is passed over whole, body and padding, in both modes; one whose body the
        // archive does not hold is where the archive ends.
        for (declared, held) in [(0, 0), (1, 512), (512, 512), (700, 1024), (513, 512)] {
            let mut label = Header::new_gnu();
            label.set_entry_type(EntryType::new(b'V'));
            label.set_mode(0o644);
            label.set_size(declared);
            label.set_path("backup").unwrap();
            label.set_cksum();
            let mut archive = label.as_bytes().to_vec();
            archive.resize(512 + held, 0xab);
            let whole = held as u64 >= declared.next_multiple_of(512);
            if whole {
                let mut file = Header::new_gnu();
                file.set_entry_type(EntryType::Regular);
                file.set_size(0);
                file.set_path("f").unwrap();
                file.set_cksum();
                archive.extend_from_slice(file.as_bytes());
            }
            let eager = read_members(&archive[..]);
            let seeking = read_members_seeking(std::io::Cursor::new(&archive));
            for members in [eager, seeking] {
                if whole {
                    let members = members.unwrap();
                    assert_eq!(members.len(), 1, "a label of {declared} bytes");
                    assert_eq!(members[0].path, b"f");
                } else {
                    assert!(matches!(members, Err(ArchiveError::Malformed { .. })));
                }
            }
        }
    }

    #[test]
    fn records_reject_a_length_that_does_not_delimit() {
        // A length running past the body, a length too short to hold a pair, a
        // record not ending in a newline, and a pair with no key are all malformed.
        assert!(PaxRecords::parse(b"99 mtime=1\n".to_vec()).is_err());
        assert!(PaxRecords::parse(b"3 a\n".to_vec()).is_err());
        assert!(PaxRecords::parse(b"11 mtime=1 ".to_vec()).is_err());
        assert!(PaxRecords::parse(b"9 =value\n".to_vec()).is_err());
        // Trailing NUL padding is not a record.
        let padded = PaxRecords::parse(b"11 mtime=1\n\0\0\0".to_vec()).unwrap();
        assert_eq!(padded.iter().count(), 1);
    }

    #[test]
    fn a_body_shorter_than_its_header_claims_is_malformed() {
        let mut stream = vec![0u8; BLOCK];
        assert!(matches!(
            read_body(&mut &stream[..], 4096),
            Err(ArchiveError::Malformed { .. })
        ));
        stream.truncate(BLOCK - 1);
        assert!(matches!(
            read_block(&mut &stream[..]),
            Err(ArchiveError::Malformed { .. })
        ));
        assert!(read_block(&mut &[][..]).unwrap().is_none());
    }

    /// A one-member archive whose `x` header declares `size` for the member that follows.
    /// The member's own header records a size of zero and carries no body, so everything
    /// the framing does with the declared size comes from the PAX record.
    fn pax_sized_archive(size: &str) -> Vec<u8> {
        let payload = format!("size={size}\n");
        // The length prefix counts itself, so it is solved for rather than measured.
        let mut len = payload.len() + 2;
        while format!("{len} ").len() + payload.len() != len {
            len += 1;
        }
        let records = format!("{len} {payload}");

        let mut out = Vec::new();
        let mut push_block = |bytes: &[u8]| {
            out.extend_from_slice(bytes);
            out.resize(out.len().next_multiple_of(BLOCK), 0);
        };

        let mut x = Header::new_gnu();
        x.set_entry_type(EntryType::XHeader);
        x.set_size(records.len() as u64);
        x.set_cksum();
        push_block(x.as_bytes());
        push_block(records.as_bytes());

        let mut h = Header::new_gnu();
        h.set_entry_type(EntryType::Regular);
        h.set_size(0);
        h.set_path("big").unwrap();
        h.set_cksum();
        push_block(h.as_bytes());

        // The end-of-archive marker.
        out.resize(out.len() + 2 * BLOCK, 0);
        out
    }

    #[test]
    fn a_pax_size_no_offset_can_hold_is_malformed() {
        // Framing a declared size computes the body's start plus its length rounded up to
        // a whole block, and each step of that has a size it cannot represent. All three
        // are one verdict — the archive does not hold the body it declares — so each is
        // named here beside the size that reaches it, since a single unchecked step is
        // enough to hand back a range the archive cannot back.
        //
        // The member's body begins 1536 bytes in, after the `x` header, its records, and
        // the member's own header.
        let cases = [
            // The round-up: no multiple of 512 at or above these fits a `u64`.
            (u64::MAX, "the round-up"),
            (u64::MAX - 510, "the round-up"),
            // Block-aligned already, so the round-up is the identity — and the sum with
            // the body's offset is what overflows.
            (u64::MAX - 511, "the sum with the offset"),
            (u64::MAX - 1000, "the sum with the offset"),
            // Both steps succeed; the body simply runs far past the end of the archive.
            (u64::MAX / 2 + 1, "the bound against the archive's length"),
        ];
        for (size, step) in cases {
            let archive = pax_sized_archive(&size.to_string());
            assert!(
                matches!(
                    read_members_seeking(std::io::Cursor::new(&archive)),
                    Err(ArchiveError::Malformed { .. })
                ),
                "size {size} framed successfully; {step} did not refuse it"
            );
            // The eager parser bounds its read by the bytes the stream holds, so it
            // reaches the same verdict by a different route.
            assert!(
                matches!(
                    read_members(&archive[..]),
                    Err(ArchiveError::Malformed { .. })
                ),
                "size {size} read successfully"
            );
        }
    }

    #[test]
    fn the_seeking_parser_records_a_body_the_archive_holds() {
        // The refusals above are worth nothing if they also refuse a sound archive. A size
        // the archive genuinely holds is recorded as a range rather than read, at the
        // offset the framing computed.
        let mut archive = pax_sized_archive("512");
        // Splice a body block in after the member's header, which is the third block.
        archive.splice(3 * BLOCK..3 * BLOCK, [0xab; BLOCK]);
        let members = read_members_seeking(std::io::Cursor::new(&archive)).unwrap();
        assert_eq!(members.len(), 1);
        assert!(matches!(
            members[0].body,
            MemberBody::Range {
                offset: 1536,
                len: 512
            }
        ));

        // A body shorter than its padding is framed from the padded length: the range is
        // the body, and the next header is read from the block boundary after it.
        let mut archive = pax_sized_archive("8");
        archive.splice(3 * BLOCK..3 * BLOCK, [0xcd; BLOCK]);
        let members = read_members_seeking(std::io::Cursor::new(&archive)).unwrap();
        assert!(matches!(
            members[0].body,
            MemberBody::Range {
                offset: 1536,
                len: 8
            }
        ));
    }
}
