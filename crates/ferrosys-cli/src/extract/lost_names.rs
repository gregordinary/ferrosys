//! `extract --lost-names`: the names in an ext filesystem's directory blocks that no inode leads
//! to, which are what is left of files whose directory and inodes are both lost.
//!
//! The search is the library's. What is here is how a name is written, and what the standard
//! error says of all of them: that nothing checks them, and what else leaves the same blocks. No
//! file's content is read, and none is claimed.

use std::fs::File;
use std::io::Write;

use ferrosys::FsTree;
use ferrosys::ext::model::ROOT_INO;
use ferrosys::ext::ondisk::FileType;
use ferrosys::ext::{LostBlock, LostName, LostNames};

use super::{How, STANDARD_OUTPUT, how_read};
use crate::json::Object;
use crate::{Error, from_read, render};

/// Search `tree` and write each name it finds to `out`, a line each or one JSON document.
pub fn write(
    mut tree: LostNames<'_, File>,
    json: bool,
    how: How,
    out: &mut dyn Write,
) -> Result<(), Error> {
    let mut put = |text: &str| {
        out.write_all(text.as_bytes()).map_err(|e| Error::Io {
            what: STANDARD_OUTPUT.to_string(),
            source: e,
        })
    };
    let searched = tree.unclaimed();
    let blocks = tree.search().map_err(from_read)?;
    let unsearched = tree.unsearched();
    let mut document = json.then(|| crate::json::Streamed::new("names"));
    if let Some(document) = &document {
        put(&document.head())?;
    }
    let mut names = 0u64;
    for block in &blocks {
        for name in tree.names(block).map_err(from_read)? {
            names += 1;
            put(&match &mut document {
                Some(document) => document.element(|o| fields(o, block, &name)),
                None => row(block, &name),
            })?;
        }
    }
    if let Some(document) = &document {
        put(&document.tail(|o| {
            how_read(o, how, tree.reader().passed_deviations());
            o.u64("directory_blocks", blocks.len() as u64);
            o.u64("searched", searched - unsearched);
            o.u64("unsearched", unsearched);
        }))?;
    }
    note(names, blocks.len(), searched - unsearched, unsearched);
    Ok(())
}

/// Say, on the standard error, what the names are worth, and what was not searched for them.
fn note(names: u64, blocks: usize, searched: u64, unsearched: u64) {
    let tool = crate::args::TOOL;
    if unsearched > 0 {
        noteln!(
            "{tool}: {} not searched, for what the list of bad ranges says of {}",
            if unsearched == 1 {
                "1 block was".to_string()
            } else {
                format!("{unsearched} blocks were")
            },
            if unsearched == 1 { "it" } else { "them" }
        );
    }
    if names == 0 {
        noteln!(
            "{tool}: none of the {searched} blocks searched, which no inode in use leads to, holds \
             a directory's names"
        );
        return;
    }
    noteln!(
        "{tool}: {names} {} in {blocks} {} that no inode in use leads to",
        if names == 1 { "name" } else { "names" },
        if blocks == 1 {
            "directory block"
        } else {
            "directory blocks"
        }
    );
    noteln!(
        "{tool}: the names were not checked, since that takes the inode of the directory they were \
         in; a deleted directory leaves such blocks too, and so does a filesystem that was here \
         before this one"
    );
}

/// What an entry says its inode is, as the other listings name it.
const fn type_name(file_type: FileType) -> &'static str {
    match file_type {
        FileType::Dir => "directory",
        FileType::RegFile => "file",
        FileType::Symlink => "symlink",
        FileType::CharDev => "char_device",
        FileType::BlockDev => "block_device",
        FileType::Fifo => "fifo",
        FileType::Socket => "socket",
        FileType::Unknown => "unknown",
    }
}

/// The line of `name`, which `block` holds: the inode number it led to, what that was, the name,
/// and what is known of where it was.
fn row(block: &LostBlock, name: &LostName) -> String {
    let place = |number| match number {
        ROOT_INO => "the root".to_string(),
        number => format!("inode {number}"),
    };
    let mut s = format!(
        "{:>10} {:<12} {} (",
        name.inode,
        type_name(name.file_type),
        render::printable(&name.name)
    );
    match (block.directory, block.parent) {
        (None, _) => s.push_str("directory not known"),
        (Some(ROOT_INO), _) | (Some(_), None) => {
            s.push_str("in ");
            s.push_str(&place(block.directory.unwrap_or(ROOT_INO)));
        }
        (Some(own), Some(parent)) => {
            s.push_str(&format!(
                "in {}, which was in {}",
                place(own),
                place(parent)
            ));
        }
    }
    s.push_str(&format!("; block {}", block.block));
    match block.marked_in_use {
        Some(true) => {}
        Some(false) => s.push_str(", which the bitmap marks free"),
        None => s.push_str(", whose bitmap does not hold"),
    }
    if name.inode_holds {
        s.push_str("; the inode holds");
    }
    s.push_str(")\n");
    s
}

/// The fields of `name`, which `block` holds. One whose answer is not known is absent.
fn fields(o: &mut Object<'_>, block: &LostBlock, name: &LostName) {
    o.bytes("name", &name.name);
    o.u64("inode", u64::from(name.inode));
    o.str("type", type_name(name.file_type));
    o.bool("inode_holds", name.inode_holds);
    if let Some(directory) = block.directory {
        o.u64("directory", u64::from(directory));
    }
    if let Some(parent) = block.parent {
        o.u64("parent", u64::from(parent));
    }
    o.u64("block", block.block);
    if let Some(marked) = block.marked_in_use {
        o.bool("marked_in_use", marked);
    }
}
