#![no_main]

//! Read a list of an image's bad ranges from arbitrary bytes, and hold it to a plain reading.
//!
//! A list is a file a caller names, so it is read as one that may hold anything: a line that is
//! no range is refused by its number, and nothing panics. What a list that reads holds is held to
//! the ranges its lines give, each taken alone: the same bytes under the same words, in order and
//! with no two of a word touching, whatever order the lines were in.
//!
//! The input is the list, a NUL, and the windows to ask of it: an offset and a length to each
//! sixteen bytes, as little-endian numbers.

use ferrosys::{BadRange, BadRanges, BadRangesError};
use libfuzzer_sys::fuzz_target;

/// A line's range as it stands: its first byte, the byte past its last, and its word.
type Given<'a> = (u64, u64, &'a str);

/// How many of the ranges' own ends are asked about, which bounds a long list's run.
const ENDS: usize = 256;

/// `field` as a number, where it is digits alone and a `u64` holds it.
fn number(field: &str) -> Option<u64> {
    field.bytes().try_fold(0u64, |sum, b| {
        let digit = b.is_ascii_digit().then(|| u64::from(b - b'0'))?;
        sum.checked_mul(10)?.checked_add(digit)
    })
}

/// What one line gives: `None` where it is refused, and `Some(None)` where it says nothing.
fn given(line: &[u8]) -> Option<Option<Given<'_>>> {
    if line.len() > BadRanges::MAX_LINE {
        return None;
    }
    // A comment may hold any bytes. Every other line is text.
    if line.trim_ascii_start().first() == Some(&b'#') {
        return Some(None);
    }
    let line = std::str::from_utf8(line).ok()?;
    let fields: Vec<&str> = line
        .split(|c: char| c.is_ascii_whitespace())
        .filter(|field| !field.is_empty())
        .collect();
    match fields[..] {
        [] => Some(None),
        [offset, length, why] => {
            let offset = number(offset)?;
            Some(Some((offset, offset.checked_add(number(length)?)?, why)))
        }
        _ => None,
    }
}

/// The list that says what `ranges` do, a line to each.
fn written<'a>(ranges: impl Iterator<Item = &'a BadRange>) -> String {
    ranges
        .map(|r| format!("{} {} {}\n", r.offset, r.length, r.why))
        .collect()
}

fuzz_target!(|data: &[u8]| {
    let cut = data.iter().position(|&b| b == 0).unwrap_or(data.len());
    let (list, windows) = (&data[..cut], data.get(cut + 1..).unwrap_or_default());
    let read = BadRanges::parse(list);

    let mut lines: Vec<&[u8]> = list.split(|&b| b == b'\n').collect();
    // What follows the last newline is a line where it holds anything.
    let last = lines.pop().filter(|last| !last.is_empty());
    // A carriage return before a newline is part of the line's end.
    for line in &mut lines {
        *line = line.strip_suffix(b"\r").unwrap_or(line);
    }
    lines.extend(last);
    let mut ranges: Vec<Given<'_>> = Vec::new();
    let mut words: Vec<&str> = Vec::new();
    for (at, line) in lines.iter().enumerate() {
        let Some(range) = given(line) else {
            assert!(
                matches!(read, Err(BadRangesError::Line { line, .. }) if line == at as u64 + 1),
                "line {} is no range: {read:?}",
                at + 1
            );
            return;
        };
        let Some((start, end, why)) = range.filter(|&(start, end, _)| start < end) else {
            continue;
        };
        if !words.contains(&why) {
            words.push(why);
        }
        if words.len() > BadRanges::MAX_WORDS {
            assert!(matches!(read, Err(BadRangesError::TooManyWords { .. })));
            return;
        }
        ranges.push((start, end, why));
    }

    let bad = read.expect("a list of ranges, comments and blank lines reads");
    assert_eq!(bad.is_empty(), ranges.is_empty());
    let held: Vec<BadRange> = bad.iter().collect();
    for pair in held.windows(2) {
        let (one, next) = (&pair[0], &pair[1]);
        assert!(
            one.why < next.why || (one.why == next.why && one.offset + one.length < next.offset),
            "{one:?} and {next:?} are out of order, or are one range"
        );
    }

    // Each end is where the answer changes, so the bytes either side of it are asked about.
    for &(start, end, _) in ranges.iter().take(ENDS) {
        for at in [start.saturating_sub(1), start, end - 1, end] {
            for &why in &words {
                assert_eq!(
                    held.iter()
                        .any(|r| *r.why == *why && r.offset <= at && at - r.offset < r.length),
                    ranges
                        .iter()
                        .any(|&(start, end, word)| word == why && start <= at && at < end),
                    "byte {at} under {why}"
                );
            }
        }
    }

    let (windows, _) = windows.as_chunks::<16>();
    let ends = ranges
        .iter()
        .take(ENDS)
        .map(|&(start, end, _)| (start.saturating_sub(1), (end - start).saturating_add(1)));
    let windows = windows.iter().take(ENDS).map(|window| {
        let number = u128::from_le_bytes(*window);
        (number as u64, (number >> 64) as u64)
    });
    for (offset, length) in ends.chain(windows) {
        let end = offset.saturating_add(length);
        let met: Vec<(u64, u64, &str)> = held
            .iter()
            .map(|r| {
                (
                    r.offset.max(offset),
                    (r.offset + r.length).min(end),
                    &*r.why,
                )
            })
            .filter(|&(start, end, _)| start < end)
            .collect();
        let within: Vec<BadRange> = bad.within(offset, length).collect();
        assert_eq!(
            within
                .iter()
                .map(|r| (r.offset, r.offset + r.length, &*r.why))
                .collect::<Vec<_>>(),
            met,
            "{length} bytes at {offset}"
        );
    }

    // What it holds, written out as a list in either order, is the same list.
    for list in [written(held.iter()), written(held.iter().rev())] {
        assert_eq!(BadRanges::parse(list.as_bytes()).as_ref(), Ok(&bad));
    }
});
