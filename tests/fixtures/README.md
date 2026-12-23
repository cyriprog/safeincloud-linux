# Public test data

[Deutsch](README.de.md)

`upstream-demo.db` is the public example file from Max Schmitt's
[golang-safe-in-cloud](https://github.com/mxschmitt/golang-safe-in-cloud),
reference revision `8819e485adaa349c404735509dae0540534b6ac3`.
The original MIT license text is preserved in `THIRD_PARTY_LICENSE`.

`python-v1-unicode.bin`, `python-v2-unicode.bin` and `interop.xml` are newly
generated, entirely fictional migration fixtures. Both encrypted files were
written by the previous Python writer using the public test password
`päss🔒-Interop`. The Rust reader must decrypt them to exactly the same XML
bytes. These files contain no user data.

`examples/format-interop.rs` creates corresponding Rust-writer files for
independent verification with the previous reader. Both directions were tested
during migration; this does not establish full support for every feature of the
proprietary Windows application.
