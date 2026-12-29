//! The JSON documents this tool emits: the envelope every one of them shares.
//!
//! The writer itself — objects, arrays, the value kinds, and the escaping of every string
//! that goes into one — is the library's [`ferrosys::json`], re-exported here rather than
//! reimplemented. A document this tool emits and the findings report the library renders
//! into it are read by the same consumer through the same `jq`, so one writer builds both
//! and there is nowhere for comma placement or escaping to drift to.
//!
//! What is this tool's own is the envelope: which schema version a document declares, and
//! that it ends in a newline.

/// The version of the document shapes this tool emits, carried as the `schema` field at the
/// head of every one of them.
///
/// A downstream parser depends on the shape, and no signature describes it, so the shape
/// names its own version — and it is named the same thing in every document the tool emits,
/// including the library's own findings report (`ferrosys::FINDINGS_SCHEMA_VERSION`), so a
/// consumer reads one field wherever it looks. It moves when a field is taken away or comes to
/// mean something else, and not when one is added: a consumer passes over a field it does not
/// know. The tool's version says what wrote a
/// document; this says what the document *is*, and the two move independently.
pub const SCHEMA_VERSION: u64 = 4;

/// The library's JSON writer, which is what builds every document here. It escapes every
/// string it is given through the library's own escaper, so a name out of an image reaches a
/// document by the same route whichever layer wrote the document.
pub use ferrosys::json::Object;

/// One whole document, ready to emit: the object `build` fills, opened with the
/// [`SCHEMA_VERSION`] field every document leads with and closed by the newline every one
/// ends in.
///
/// Both of those are contract rather than convention — a consumer reads the schema field
/// wherever it looks, and a document that did not end in a newline would run into whatever
/// followed it on a stream. Stamping them here makes them properties of the writer instead
/// of a step each command has to remember.
pub fn document(build: impl FnOnce(&mut Object<'_>)) -> String {
    let mut out = String::new();
    let mut o = Object::new(&mut out);
    o.u64("schema", SCHEMA_VERSION);
    build(&mut o);
    o.end();
    out.push('\n');
    out
}

/// A document holding one array of objects, written an object at a time: for a list too long
/// to hold whole, in the envelope [`document`] gives every document.
///
/// [`head`](Self::head), each [`element`](Self::element) and [`tail`](Self::tail) written in
/// that order are the bytes [`document`] builds for the same array.
pub struct Streamed {
    key: &'static str,
    written: bool,
}

impl Streamed {
    /// A document whose array is under `key`.
    pub fn new(key: &'static str) -> Self {
        Self {
            key,
            written: false,
        }
    }

    /// Everything before the first element: the opening brace, the schema field, and the
    /// array's key and bracket.
    pub fn head(&self) -> String {
        let mut out = String::new();
        let mut o = Object::new(&mut out);
        o.u64("schema", SCHEMA_VERSION);
        // The array is opened and left so: its elements and its close are written apart.
        let _ = o.arr(self.key);
        out
    }

    /// One element: the object `build` fills, after the comma that separates it from the one
    /// before it.
    pub fn element(&mut self, build: impl FnOnce(&mut Object<'_>)) -> String {
        let mut out = String::new();
        if self.written {
            out.push(',');
        }
        self.written = true;
        let mut o = Object::new(&mut out);
        build(&mut o);
        o.end();
        out
    }

    /// Everything after the last element: the close of the array, the fields `build` adds after
    /// it, the close of the document, and the newline every document ends in.
    pub fn tail(&self, build: impl FnOnce(&mut Object<'_>)) -> String {
        let mut fields = String::new();
        let mut o = Object::new(&mut fields);
        build(&mut o);
        o.end();
        // The fields go on from the array rather than opening an object of their own.
        match fields
            .strip_prefix("{")
            .expect("an object opens with a brace")
        {
            "}" => "]}\n".to_string(),
            rest => format!("],{rest}\n"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Streamed, document};

    #[test]
    fn a_document_streamed_an_element_at_a_time_is_the_document_built_whole() {
        let names = ["a", "b\"c", "d"];
        for count in 0..=names.len() {
            let whole = document(|o| {
                let mut a = o.arr("entries");
                for name in &names[..count] {
                    let mut j = a.obj();
                    j.str("path", name);
                    j.end();
                }
                a.end();
                o.bool("whole", true);
            });
            let mut streamed = Streamed::new("entries");
            let mut out = streamed.head();
            for name in &names[..count] {
                out.push_str(&streamed.element(|j| j.str("path", name)));
            }
            out.push_str(&streamed.tail(|o| o.bool("whole", true)));
            assert_eq!(out, whole, "{count} elements");
        }
    }

    #[test]
    fn every_document_declares_its_schema_and_ends_in_a_newline() {
        // The two properties this module adds to the library's writer. A consumer reads the
        // schema field wherever it looks, and a document that did not end in a newline would
        // run into whatever followed it on a stream.
        let out = document(|o| o.bool("written", true));
        assert_eq!(out, "{\"schema\":4,\"written\":true}\n");
        // Empty but for the envelope is still a document.
        assert_eq!(document(|_| {}), "{\"schema\":4}\n");
    }
}
