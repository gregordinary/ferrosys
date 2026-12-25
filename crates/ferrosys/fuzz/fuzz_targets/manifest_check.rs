#![no_main]

//! Hold one manifest to another, each arbitrary bytes, and the answer to what the two hold.
//!
//! A recorded manifest is a file a caller names, so it is read as one that may hold anything:
//! a check refuses what does not open as a manifest, and never panics on the rest. What it
//! answers is held to a plain count of the lines: a line is a difference as often as one
//! manifest holds it more than the other does, whatever order each is in, and the lines named
//! are the first of those, in order, as far as there is room for their text.
//!
//! The input is the recorded manifest, a NUL, and the one written, in pieces whose length its
//! last byte gives.

use std::collections::HashMap;
use std::io::Write;

use ferrosys::{ManifestCheck, ManifestDifferences};
use libfuzzer_sys::fuzz_target;

/// The lines of `text`: a carriage return ends one with its newline, and an empty one is none.
fn lines(text: &[u8]) -> Vec<&[u8]> {
    text.split(|&b| b == b'\n')
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
        .filter(|line| !line.is_empty())
        .collect()
}

/// Each line of `these` that `those` holds fewer times, as often as it does.
fn beyond<'a>(these: &[&'a [u8]], those: &[&'a [u8]]) -> Vec<&'a [u8]> {
    let mut left: HashMap<&[u8], usize> = HashMap::new();
    for line in those {
        *left.entry(line).or_default() += 1;
    }
    let mut more = Vec::new();
    for line in these {
        match left.get_mut(line) {
            Some(times) if *times > 0 => *times -= 1,
            _ => more.push(*line),
        }
    }
    more
}

/// `named` is of the lines `want` gives and no others, and with `more` counts them all.
fn held_to(named: &[String], more: u64, want: &[&[u8]]) {
    let mut left: Vec<String> = want
        .iter()
        .map(|line| String::from_utf8_lossy(line).into_owned())
        .collect();
    assert_eq!(named.len() as u64 + more, left.len() as u64);
    for line in named {
        let at = left
            .iter()
            .position(|l| l == line)
            .expect("a line named is one that differs");
        left.swap_remove(at);
    }
}

fuzz_target!(|data: &[u8]| {
    let Some(cut) = data.iter().position(|&b| b == 0) else {
        let _ = ManifestCheck::new(data).map(ManifestCheck::finish);
        return;
    };
    let (recorded, written) = (&data[..cut], &data[cut + 1..]);
    let piece = usize::from(data[data.len() - 1]).max(1);
    let check = |any_version: bool| -> Option<ManifestDifferences> {
        let mut check = ManifestCheck::new(recorded).ok()?;
        if any_version {
            check = check.any_version();
        }
        for piece in written.chunks(piece) {
            check
                .write_all(piece)
                .expect("a check of bytes held in memory reads them");
        }
        Some(
            check
                .finish()
                .expect("a check of bytes held in memory reads them"),
        )
    };
    let Some(whole) = check(false) else {
        assert!(check(true).is_none());
        return;
    };
    let (theirs, ours) = (lines(recorded), lines(written));
    let (removed, added) = (beyond(&theirs, &ours), beyond(&ours, &theirs));
    held_to(&whole.removed, whole.more_removed, &removed);
    held_to(&whole.added, whole.more_added, &added);
    assert_eq!(whole.lines(), (removed.len() + added.len()) as u64);
    assert_eq!(whole.is_empty(), removed.is_empty() && added.is_empty());
    assert_eq!(whole.recorded_version, None);
    let text: usize = whole
        .removed
        .iter()
        .chain(&whole.added)
        .map(String::len)
        .sum();
    // A byte that is not UTF-8 is named by a character of three.
    assert!(text <= 3 * ManifestDifferences::MAX_TEXT);

    // Another version is let be for the first line alone, so nothing else is.
    let let_be = check(true).expect("the same recorded manifest opens");
    if let_be.recorded_version.is_none() {
        assert_eq!(let_be, whole);
    } else {
        held_to(
            &let_be.removed,
            let_be.more_removed,
            &beyond(&theirs[1..], &ours[1..]),
        );
        held_to(
            &let_be.added,
            let_be.more_added,
            &beyond(&ours[1..], &theirs[1..]),
        );
    }
});
