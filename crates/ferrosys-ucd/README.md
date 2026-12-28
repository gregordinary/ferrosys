# ferrosys-ucd

The Unicode tables needed to compare names on an APFS volume, as four sorted constants. If you
use [`ferrosys`](https://crates.io/crates/ferrosys), its `apfs` feature adds this crate for you,
and uses the tables to compare and hash names. There is one constant per table:

- `DECOMPOSITION`: every code point's full canonical decomposition
- `COMBINING_CLASS`: every nonzero canonical combining class
- `CASE_FOLDING`: every full case folding, statuses C and F
- `ASSIGNED`: every range of assigned code points, with the version that assigned it

Each table is sorted by code point, so you can look one up with a binary search:

```rust
let table = ferrosys_ucd::DECOMPOSITION;
let at = table.binary_search_by_key(&0xE9, |(cp, _)| *cp).expect("U+00E9 decomposes");
assert_eq!(table[at].1, &[0x65, 0x301]);
```

The tables are generated from `UnicodeData.txt`, `CaseFolding.txt` and `DerivedAge.txt` in
Unicode 17.0.0. The crate's API documentation gives the SHA-256 digest of each file. The crate is
`no_std` and builds on Rust 1.88 or newer.

## License

The tables are data from the Unicode Character Database, distributed under the Unicode
License v3. [LICENSE-UNICODE](LICENSE-UNICODE) has its copyright and permission notice.
