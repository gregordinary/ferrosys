# ferrosys-lzfse

LZVN and LZFSE decoders in safe Rust. Both are Apple's encodings, and macOS compresses files
on an APFS volume with them. If you use [`ferrosys`](https://crates.io/crates/ferrosys), its
`lzvn` and `lzfse` features add this crate for you.

Pass a decoder your input and an output buffer. It decodes the one stream at the start of the
input, and returns how many bytes it read and how many it wrote:

```rust
// An LZVN stream: a literal of five bytes, then the end-of-stream instruction.
let stream = [0xE5, b'h', b'e', b'l', b'l', b'o', 0x06, 0, 0, 0, 0, 0, 0, 0];
let mut out = [0u8; 16];
let decoded = ferrosys_lzfse::decompress_lzvn(&stream, &mut out).expect("a well-formed stream");
assert_eq!(&out[..decoded.produced], b"hello");
assert_eq!(decoded.consumed, stream.len());
```

- **The output buffer is the limit.** A stream that would expand past it is an error, so
  untrusted input can't make a decoder write more than you allowed. Only the first `produced`
  bytes are the result. A decoder can write anything in the rest of the buffer.
- **Bytes after the stream are ignored.** If your input should be exactly one stream, check that
  `consumed` equals the input's length.

A decoder returns one of three errors:

- `Error::Malformed`: the stream isn't well formed.
- `Error::Unsupported`: the stream uses a part of the encoding that this crate doesn't decode,
  such as an LZFSE block that stores its tables whole. Those blocks start with `bvx1`.
- `Error::Overrun`: the stream expands past the buffer.

## Memory use

The LZVN decoder allocates nothing. The LZFSE decoder never has more than 40,000 bytes of heap in
use, however long the stream is. It allocates the literals of each entropy-coded block, and frees
them before the next block. The block's tables take 7,888 bytes of stack. The test
`each_decoder_holds_no_more_heap_than_the_crate_documents` measures the heap use.

## Requirements

The crate builds on Rust 1.88 or newer.

## License

The decoders are derived from the ones in Apple's lzfse project, and are distributed under
its BSD-3-Clause license. [LICENSE](LICENSE) has the license text and its copyright
notices.
