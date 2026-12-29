# ferrosys-ucd

The Unicode tables needed to compare names on an APFS volume, looked up by code point. If you
use [`ferrosys`](https://crates.io/crates/ferrosys), its `apfs` feature adds this crate for you,
and uses the tables to compare and hash names. There is one function per table:

- `decomposition`: a code point's full canonical decomposition
- `combining_class`: a code point's canonical combining class
- `case_folding`: a code point's full case folding, statuses C and F
- `assigned_in`: the version of Unicode that assigned a code point

A code point that decomposes or folds to itself gives `None`:

```rust
assert_eq!(ferrosys_ucd::decomposition(0xE9), Some(&[0x65, 0x301][..]));
assert_eq!(ferrosys_ucd::case_folding(0x41), Some(&[0x61][..]));
assert_eq!(ferrosys_ucd::case_folding(0x61), None);
```

The tables are generated from `UnicodeData.txt`, `CaseFolding.txt` and `DerivedAge.txt` in
Unicode 17.0.0. The crate's API documentation gives the SHA-256 digest of each file. The crate is
`no_std` and builds on Rust 1.88 or newer.

## License

The tables are data from the Unicode Character Database, distributed under the Unicode
License v3. [LICENSE-UNICODE](LICENSE-UNICODE) has its copyright and permission notice.
