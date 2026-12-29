//! The list `--paths-from` names: which paths of the image a run is of, and what a run says of
//! those that are not simply there.
//!
//! A line is a path as `--list` prints one, with its escapes, so what a listing gave goes back
//! in as it is. Finding each path is the library's [`choose`](ferrosys::choose), and what is
//! deleted is found by the names a listing of it gives.

use std::fs::File;
use std::io::Read;

use ferrosys::{Found, TreeError, from_printable};

use crate::Error;
use crate::args::Stream;
use crate::json::Object;
use crate::render;

/// A list as one read of its file gave it, so what a manifest records of it is what the run was
/// of.
pub struct PathList {
    /// Each path, as the bytes it is in the image.
    pub paths: Vec<Vec<u8>>,
    /// The file, whole.
    pub bytes: Vec<u8>,
}

impl PathList {
    /// The list at `from`. A line that is no path is an error naming it.
    pub fn read(from: &Stream) -> Result<Self, Error> {
        let mut bytes = Vec::new();
        let (name, read) = match from {
            Stream::Std => (
                "standard input".to_string(),
                std::io::stdin().lock().read_to_end(&mut bytes),
            ),
            Stream::File(path) => (
                render::path(path),
                File::open(path).and_then(|mut file| file.read_to_end(&mut bytes)),
            ),
        };
        let paths = read
            .map_err(|source| Error::Io {
                what: name.clone(),
                source,
            })
            .and_then(|_| {
                parse(&bytes).map_err(|(line, fault)| Error::PathList {
                    list: name,
                    line,
                    fault,
                })
            })?;
        Ok(Self { paths, bytes })
    }
}

/// The paths `list` holds, or the first line that is not one, counted from 1, and why.
///
/// A line ends at a line feed, or at a carriage return and a line feed: a name with either in it
/// has it as an escape. An empty line says nothing.
fn parse(list: &[u8]) -> Result<Vec<Vec<u8>>, (usize, String)> {
    let mut paths = Vec::new();
    for (index, line) in list.split(|&b| b == b'\n').enumerate() {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            continue;
        }
        if line[0] != b'/' {
            let fault = "a path here begins with /, as --list prints one".to_string();
            return Err((index + 1, fault));
        }
        paths.push(from_printable(line).map_err(|e| (index + 1, e.to_string()))?);
    }
    Ok(paths)
}

/// One path of the list, and what the image has for it.
pub struct Answer {
    /// The path, as the bytes it is in the image.
    path: Vec<u8>,
    /// Where each symbolic link it goes through is.
    links: Vec<Vec<u8>>,
    named: Named,
}

/// What a path of the list names.
enum Named {
    /// What is at each of these: one place, but for a path more than one deleted entry was found
    /// at.
    At(Vec<Vec<u8>>),
    /// A symbolic link that leads to nothing in the image.
    Dangling,
    /// Nothing, and whether looking for it read on past a deviation.
    Absent { read_past: bool },
    /// Not known, for this reason.
    Unread(TreeError),
}

impl Answer {
    /// What the library found for one path.
    pub fn of(chosen: ferrosys::ChosenPath) -> Self {
        Self {
            path: chosen.path,
            links: chosen.links,
            named: match chosen.found {
                Found::At(path) => Named::At(vec![rooted(path)]),
                Found::Dangling => Named::Dangling,
                Found::Unread(error) => Named::Unread(error),
                Found::Absent { read_past, .. } => Named::Absent { read_past },
                // An answer the library gains is one it has no more to say of here.
                _ => Named::Absent { read_past: false },
            },
        }
    }

    /// `path`, which names what a tree of deleted entries has at each of `at`.
    pub fn at(path: &[u8], at: Vec<Vec<u8>>) -> Self {
        Self {
            path: path.to_vec(),
            links: Vec::new(),
            named: if at.is_empty() {
                Named::Absent { read_past: false }
            } else {
                Named::At(at.into_iter().map(rooted).collect())
            },
        }
    }

    /// Whether the path names something in the image.
    pub fn is_held(&self) -> bool {
        matches!(self.named, Named::At(_) | Named::Dangling)
    }

    /// Whether what the path names is not known, because what it goes through does not read.
    pub fn is_unread(&self) -> bool {
        matches!(self.named, Named::Unread(_))
    }

    /// Why what the path names is not known, where it is not.
    pub fn into_unread(self) -> Option<TreeError> {
        match self.named {
            Named::Unread(error) => Some(error),
            _ => None,
        }
    }

    /// Whether the path names what is at that path and nothing more is to be said of it.
    fn is_plain(&self) -> bool {
        matches!(&self.named, Named::At(at) if *at == [&self.path[..]])
    }

    /// Say, on the standard error, what a run of this path does not write as asked.
    fn note(&self) {
        let said = match &self.named {
            Named::At(_) => return,
            Named::Dangling => "a symbolic link that leads to nothing in the image, and the link \
                                alone is given"
                .to_string(),
            Named::Absent { read_past: false } => "not in the image".to_string(),
            Named::Absent { read_past: true } => "not found, and the directories it would be in \
                                                  read only past what --strict refuses, so it \
                                                  may have been lost"
                .to_string(),
            Named::Unread(reason) => {
                format!("not known, because what it goes through does not read: {reason}")
            }
        };
        noteln!(
            "{}: {}: {said}",
            crate::args::TOOL,
            render::printable(&self.path)
        );
    }

    /// The fields of the path in a document: the `path`, then `at` and `links` where what it
    /// names is elsewhere, or why it names nothing.
    pub fn fields(&self, o: &mut Object<'_>) {
        o.bytes("path", &self.path);
        let mut places = |key: &str, paths: &[Vec<u8>]| {
            let mut a = o.arr(key);
            for path in paths {
                let mut place = a.obj();
                place.bytes("path", path);
                place.end();
            }
            a.end();
        };
        if let Named::At(at) = &self.named {
            places("at", at);
        }
        if !self.links.is_empty() {
            places("links", &self.links);
        }
        match &self.named {
            Named::At(_) => {}
            Named::Dangling => o.bool("dangling", true),
            Named::Absent { read_past } => {
                o.bool("absent", true);
                if *read_past {
                    o.bool("read_past", true);
                }
            }
            Named::Unread(reason) => o.str("unread", &reason.to_string()),
        }
    }
}

/// `path` as a listing prints it: `/` for the root, whose path a walk gives as empty.
fn rooted(path: Vec<u8>) -> Vec<u8> {
    if path.is_empty() { b"/".to_vec() } else { path }
}

/// Those of `answers` a document lists: each path that is not simply there.
pub fn listed(answers: &[Answer]) -> impl Iterator<Item = &Answer> {
    answers.iter().filter(|answer| !answer.is_plain())
}

/// Say, on the standard error, each path of the list a run does not write as asked. The list is
/// this run's, so every one is named.
pub fn note(answers: &[Answer]) {
    if answers.is_empty() {
        noteln!(
            "{}: --paths-from lists no path, so nothing but the root is given",
            crate::args::TOOL
        );
    }
    for answer in answers {
        answer.note();
    }
}

#[cfg(test)]
mod tests {
    use super::parse;

    #[test]
    fn a_line_is_a_path_as_a_listing_prints_it() {
        let paths = parse(b"/etc\r\n\n/a b \n/x\\x0ay\\\\z\n/\xff\n/last").expect("a list");
        let want: [&[u8]; 5] = [b"/etc", b"/a b ", b"/x\ny\\z", b"/\xff", b"/last"];
        assert_eq!(paths, want);
        assert!(parse(b"").expect("an empty list").is_empty());
        // One that ends the line and is the name's own is an escape.
        assert_eq!(parse(b"/a\\x0d\r\n").expect("a list"), [b"/a\r"]);
    }

    #[test]
    fn a_line_that_is_no_path_is_named_by_its_number() {
        let (line, fault) = parse(b"/a\n\n-rw-r--r-- /b\n").expect_err("no path");
        assert_eq!(line, 3);
        assert!(fault.contains("begins with /"), "{fault}");
        let (line, fault) = parse(b"/a\n/b\\q").expect_err("no escape");
        assert_eq!(line, 2);
        assert!(fault.contains("backslash at byte 2"), "{fault}");
    }
}
