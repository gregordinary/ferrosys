# ferrosys-lzfse

LZVN and LZFSE decoders in safe Rust. They are two of Apple's compression encodings, and two
of those an APFS compressed file keeps its content in. The `lzvn` and `lzfse` features of
[`ferrosys`](https://crates.io/crates/ferrosys) compile this crate.

Each decoder reads the stream at the start of its input into a buffer the caller sizes. It
answers with the bytes of the input the stream took and the bytes it produced. The buffer bounds
the work, and a stream that expands past it is refused. What the buffer holds past the bytes
produced is unspecified. Bytes after the stream's end are not
read, so a caller holding a stream to its whole input compares the two lengths.

```rust
// An LZVN stream: a literal of five bytes, then the end-of-stream instruction.
let stream = [0xE5, b'h', b'e', b'l', b'l', b'o', 0x06, 0, 0, 0, 0, 0, 0, 0];
let mut out = [0u8; 16];
let decoded = ferrosys_lzfse::decompress_lzvn(&stream, &mut out).expect("a well-formed stream");
assert_eq!(&out[..decoded.produced], b"hello");
assert_eq!(decoded.consumed, stream.len());
```

A stream that is not well formed is `Error::Malformed`. A part of an encoding this crate does
not decode is `Error::Unsupported`. An LZFSE block whose tables are stored whole, opening with
`bvx1`, is one.

The LZVN decoder allocates nothing. The LZFSE decoder holds at most 40,000 bytes of heap at once,
however long the stream is. Each entropy-coded block allocates its literals, and frees them before
the next block. Its tables, 7,888 bytes, are on the stack.
`each_decoder_holds_no_more_heap_than_the_crate_documents` measures this.

The crate builds on Rust 1.88 or newer.

## License

The decoders are derived from the ones in Apple's lzfse project, and are distributed under
its BSD-3-Clause license. [LICENSE](LICENSE) carries the license text and its copyright
notices.
