//! Which bytes of an image are not to be taken for the medium's own.
//!
//! An imager that cannot read a sector leaves something in its place, usually zeros, and a disk
//! written over by mistake holds another disk's bytes where the write went. Neither shows in the
//! image. Whoever made it can know, and [`BadRanges`] is how they say so.

use std::io::BufRead;
use std::sync::Arc;

use crate::io::io_error;

/// A run of an image's bytes that are not to be taken for the medium's own, and why.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct BadRange {
    /// The first byte, counted from the start of the image.
    pub offset: u64,
    /// How many bytes, which is at least one.
    pub length: u64,
    /// The word the list gives for it, as it was given.
    pub why: Arc<str>,
}

/// The bytes of an image that are not to be taken for the medium's own: those an imager never
/// read, those two reads of a medium disagree about, or those something was written over.
///
/// Each range carries a word for why, which means nothing here and is handed back as it was
/// given. Ranges may be given in any order and may overlap. Those of one word are kept merged,
/// so two lists saying the same of every byte are equal. A byte given under two words is in a
/// range of each.
///
/// Cloning one is cheap, however many ranges it holds.
///
/// ```
/// use ferrosys::BadRanges;
///
/// let list = "\
/// ## the second pass
/// 1048576 512 failed
/// 1049088 512 failed
/// 0 4096 overwritten
/// ";
/// let bad = BadRanges::parse(list.as_bytes())?;
/// // Two ranges that touch, under one word, are one.
/// assert_eq!(bad.iter().count(), 2);
///
/// // What a read of 4096 bytes at 1046528 takes in of them.
/// let met: Vec<_> = bad.within(1_046_528, 4096).collect();
/// assert_eq!((met[0].offset, met[0].length, &*met[0].why), (1_048_576, 1024, "failed"));
/// # Ok::<(), ferrosys::BadRangesError>(())
/// ```
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct BadRanges {
    /// One entry a word, in the words' order, or `None` where there is no range.
    words: Option<Arc<[Word]>>,
}

/// The ranges given under one word.
#[derive(PartialEq, Eq, Debug)]
struct Word {
    why: Arc<str>,
    /// Each range's first byte and the byte past its last, in order, no two touching.
    runs: Vec<(u64, u64)>,
}

/// Why a list of ranges was refused.
#[derive(Clone, PartialEq, Eq, Debug, thiserror::Error)]
#[non_exhaustive]
pub enum BadRangesError {
    /// The list could not be read.
    #[error("i/o error: {message}")]
    Io {
        /// How the failure classified itself.
        kind: std::io::ErrorKind,
        /// What it said.
        message: String,
    },
    /// A line is not a range, a comment, or blank.
    #[error("line {line}: {fault}")]
    Line {
        /// Which line, counted from 1.
        line: u64,
        /// What is wrong with it.
        fault: &'static str,
    },
    /// The ranges are given under more words than [`BadRanges::MAX_WORDS`].
    #[error("the ranges are given under more than {limit} different words")]
    TooManyWords {
        /// The most there may be.
        limit: usize,
    },
}

io_error!(BadRangesError);

impl BadRanges {
    /// The most different words one list's ranges may be given under.
    pub const MAX_WORDS: usize = 64;

    /// The longest line [`parse`](Self::parse) reads, in bytes, its end not counted.
    pub const MAX_LINE: usize = 4096;

    /// No ranges: every byte is the medium's own.
    #[must_use]
    pub const fn new() -> Self {
        Self { words: None }
    }

    /// Read a list, one range to a line: `OFFSET LENGTH WHY`, separated by spaces or tabs.
    ///
    /// The numbers are decimal and count bytes, the offset from the start of the image, and
    /// `WHY` is one word. A line that is blank or begins with `#` says nothing. A range of no
    /// bytes is taken and holds none.
    ///
    /// # Errors
    ///
    /// [`BadRangesError::Line`] naming the first line that is none of those, or is longer than
    /// [`MAX_LINE`](Self::MAX_LINE); [`BadRangesError::TooManyWords`]; and
    /// [`BadRangesError::Io`] where `list` does not read.
    pub fn parse(mut list: impl BufRead) -> Result<Self, BadRangesError> {
        let mut gathered = Gathered::default();
        let mut line = Vec::new();
        for number in 1u64.. {
            line.clear();
            // One byte past the longest line and its end, so a longer one shows as that.
            let mut held = std::io::Read::take(&mut list, Self::MAX_LINE as u64 + 2);
            if held.read_until(b'\n', &mut line)? == 0 {
                break;
            }
            if line.last() == Some(&b'\n') {
                line.pop();
            }
            let refused = |fault| BadRangesError::Line {
                line: number,
                fault,
            };
            if line.len() > Self::MAX_LINE {
                return Err(refused("it is longer than a line may be"));
            }
            if let Some((offset, length, why)) = fields(&line).map_err(refused)? {
                gathered.add(offset, length, why).map_err(|e| match e {
                    Refused::PastTheEnd => {
                        refused("the range ends past the last byte there can be")
                    }
                    Refused::TooManyWords => BadRangesError::TooManyWords {
                        limit: Self::MAX_WORDS,
                    },
                })?;
            }
        }
        Ok(gathered.settled())
    }

    /// Whether there is no range.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.words.is_none()
    }

    /// Every range, by its word and then by where it lies.
    pub fn iter(&self) -> impl Iterator<Item = BadRange> + '_ {
        self.words()
            .iter()
            .flat_map(|word| word.runs.iter().map(|&(start, end)| word.range(start, end)))
    }

    /// What the `length` bytes from `offset` on take in of the ranges, each cut to those bytes,
    /// by its word and then by where it lies. No bytes take in none.
    pub fn within(&self, offset: u64, length: u64) -> impl Iterator<Item = BadRange> + '_ {
        let end = offset.saturating_add(length);
        self.words().iter().flat_map(move |word| {
            let first = word.runs.partition_point(|&(_, stop)| stop <= offset);
            word.runs[first..]
                .iter()
                .take_while(move |&&(start, _)| start.max(offset) < end)
                .map(move |&(start, stop)| word.range(start.max(offset), stop.min(end)))
        })
    }

    fn words(&self) -> &[Word] {
        self.words.as_deref().unwrap_or_default()
    }
}

impl Word {
    fn range(&self, start: u64, end: u64) -> BadRange {
        BadRange {
            offset: start,
            length: end - start,
            why: Arc::clone(&self.why),
        }
    }
}

/// The offset, the length and the word of a line, or `None` where it says nothing.
fn fields(line: &[u8]) -> Result<Option<(u64, u64, &str)>, &'static str> {
    let line = std::str::from_utf8(line).map_err(|_| "it is not text")?;
    let mut fields = line.split_ascii_whitespace();
    let Some(offset) = fields.next().filter(|first| !first.starts_with('#')) else {
        return Ok(None);
    };
    let offset = decimal(offset).ok_or("the offset is not a decimal number of bytes")?;
    let length = fields.next().ok_or("it gives no length")?;
    let length = decimal(length).ok_or("the length is not a decimal number of bytes")?;
    let why = fields.next().ok_or("it gives no word for why")?;
    if fields.next().is_some() {
        return Err("it goes on past the one word for why");
    }
    Ok(Some((offset, length, why)))
}

/// `field` as a number, where it is digits alone.
fn decimal(field: &str) -> Option<u64> {
    // `parse` takes a sign as well.
    field
        .bytes()
        .all(|b| b.is_ascii_digit())
        .then(|| field.parse().ok())
        .flatten()
}

/// The ranges of a list being read.
#[derive(Default)]
struct Gathered {
    words: std::collections::BTreeMap<Arc<str>, Vec<(u64, u64)>>,
}

/// Why a range was not taken.
enum Refused {
    PastTheEnd,
    TooManyWords,
}

impl Gathered {
    fn add(&mut self, offset: u64, length: u64, why: &str) -> Result<(), Refused> {
        let end = offset.checked_add(length).ok_or(Refused::PastTheEnd)?;
        if length == 0 {
            return Ok(());
        }
        if let Some(runs) = self.words.get_mut(why) {
            runs.push((offset, end));
            return Ok(());
        }
        if self.words.len() == BadRanges::MAX_WORDS {
            return Err(Refused::TooManyWords);
        }
        self.words.insert(why.into(), vec![(offset, end)]);
        Ok(())
    }

    /// The ranges in order, each word's merged where they overlap or touch.
    fn settled(self) -> BadRanges {
        let words: Vec<Word> = self
            .words
            .into_iter()
            .map(|(why, mut runs)| {
                runs.sort_unstable();
                runs.dedup_by(|next, kept| {
                    let joins = next.0 <= kept.1;
                    if joins {
                        kept.1 = kept.1.max(next.1);
                    }
                    joins
                });
                Word { why, runs }
            })
            .collect();
        BadRanges {
            words: (!words.is_empty()).then(|| words.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{BadRanges, BadRangesError};

    fn parse(list: &str) -> Result<BadRanges, BadRangesError> {
        BadRanges::parse(list.as_bytes())
    }

    /// What `ranges` holds, as plain values.
    fn plain(ranges: impl Iterator<Item = super::BadRange>) -> Vec<(u64, u64, String)> {
        ranges
            .map(|r| (r.offset, r.length, r.why.to_string()))
            .collect()
    }

    fn fault(list: &str) -> (u64, &'static str) {
        match parse(list) {
            Err(BadRangesError::Line { line, fault }) => (line, fault),
            other => panic!("{list:?} gave {other:?}"),
        }
    }

    #[test]
    fn a_list_reads_in_any_order_and_one_words_ranges_are_merged() {
        let bad = parse(
            "# OFFSET LENGTH WHY\n\n  \t\n1024 512 failed\r\n0\t512\tfailed\n512 512 failed\n\
             4096 10 failed\n4100 2 failed\n100 1000 not-tried",
        )
        .expect("a list");
        assert_eq!(
            plain(bad.iter()),
            [
                (0, 1536, "failed".into()),
                (4096, 10, "failed".into()),
                (100, 1000, "not-tried".into()),
            ]
        );
        let other = parse("100 1000 not-tried\n4096 10 failed\n0 1536 failed\n").expect("a list");
        assert_eq!(bad, other, "the same bytes under the same words");
    }

    #[test]
    fn a_list_that_says_nothing_is_no_ranges() {
        for list in [
            "",
            "\n",
            "# 0 512 failed\n",
            "  # indented\n",
            "7 0 failed\n",
        ] {
            let bad = parse(list).expect("a list");
            assert!(bad.is_empty(), "{list:?}");
            assert_eq!(bad, BadRanges::new());
            assert_eq!(bad.within(0, u64::MAX).count(), 0);
        }
    }

    #[test]
    fn a_line_that_is_no_range_is_named() {
        assert_eq!(fault("0 1 a\nx 1 a\n").0, 2);
        assert!(fault("+1 1 a").1.contains("offset"));
        assert!(fault("0x10 1 a").1.contains("offset"));
        assert!(fault("18446744073709551616 1 a").1.contains("offset"));
        assert!(fault("1").1.contains("no length"));
        assert!(fault("1 -1 a").1.contains("length is not"));
        assert!(fault("1 1").1.contains("no word"));
        assert!(fault("1 1 a # why").1.contains("one word"));
        assert!(
            fault("18446744073709551615 1 a")
                .1
                .contains("past the last")
        );
        assert!(matches!(
            BadRanges::parse(&b"1 1 \xff"[..]),
            Err(BadRangesError::Line { line: 1, .. })
        ));
    }

    #[test]
    fn the_last_bytes_there_can_be_are_a_range() {
        let bad = parse("18446744073709551614 1 a").expect("a list");
        assert_eq!(bad.within(u64::MAX - 1, u64::MAX).count(), 1);
        assert_eq!(bad.within(u64::MAX, 1).count(), 0);
    }

    #[test]
    fn a_line_is_read_up_to_the_longest_there_may_be() {
        let word = "w".repeat(BadRanges::MAX_LINE - 4);
        for end in ["", "\n"] {
            let bad = parse(&format!("0 1 {word}{end}")).expect("the longest line");
            assert_eq!(bad.iter().count(), 1);
            assert_eq!(fault(&format!("0 1 {word}w{end}")).0, 1);
        }
        // One without an end is refused after as much of it as a line may be.
        assert_eq!(fault(&"#".repeat(BadRanges::MAX_LINE * 3)).0, 1);
    }

    #[test]
    fn as_many_words_as_there_may_be_are_taken_and_no_more() {
        let list = |words: usize| {
            (0..words)
                .map(|n| format!("{n} 1 w{n}\n"))
                .collect::<String>()
        };
        let bad = parse(&list(BadRanges::MAX_WORDS)).expect("a list");
        assert_eq!(bad.iter().count(), BadRanges::MAX_WORDS);
        assert_eq!(
            parse(&list(BadRanges::MAX_WORDS + 1)),
            Err(BadRangesError::TooManyWords {
                limit: BadRanges::MAX_WORDS
            })
        );
    }

    #[test]
    fn a_failing_list_is_an_i_o_error() {
        struct Fails;
        impl std::io::Read for Fails {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("the disk is gone"))
            }
        }
        assert!(matches!(
            BadRanges::parse(std::io::BufReader::new(Fails)),
            Err(BadRangesError::Io { .. })
        ));
    }

    /// Every short window over a list whose ranges overlap, touch, repeat and nest, against each
    /// byte asked on its own.
    #[test]
    fn a_window_takes_in_exactly_the_bytes_the_list_names() {
        let given = [
            (3, 4, "a"),
            (5, 1, "a"),
            (7, 2, "a"),
            (12, 3, "a"),
            (4, 9, "b"),
            (20, 1, "b"),
        ];
        let list: String = given
            .iter()
            .map(|(offset, length, why)| format!("{offset} {length} {why}\n"))
            .collect();
        let bad = parse(&list).expect("a list");
        for offset in 0..24u64 {
            for length in 0..24u64 {
                let mut met = Vec::new();
                for range in bad.within(offset, length) {
                    assert!(range.length > 0);
                    met.extend(
                        (range.offset..range.offset + range.length)
                            .map(|b| (range.why.to_string(), b)),
                    );
                }
                let mut wanted = Vec::new();
                for why in ["a", "b"] {
                    for byte in offset..offset + length {
                        let named = given
                            .iter()
                            .any(|&(at, len, w)| w == why && (at..at + len).contains(&byte));
                        if named {
                            wanted.push((why.to_string(), byte));
                        }
                    }
                }
                assert_eq!(met, wanted, "{length} bytes at {offset}");
            }
        }
    }
}
