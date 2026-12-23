# Attribution and third-party notices

[Deutsch](THIRD_PARTY_NOTICES.de.md)

## Max Schmitt: golang-safe-in-cloud

- Author: Max Schmitt, Copyright (c) 2017 Max Schmitt.
- Original repository: https://github.com/mxschmitt/golang-safe-in-cloud
- Reference revision:
  https://github.com/mxschmitt/golang-safe-in-cloud/tree/8819e485adaa349c404735509dae0540534b6ac3
- License: MIT. The complete original license text remains unchanged in
  [THIRD_PARTY_LICENSE](THIRD_PARTY_LICENSE).

The work on the SafeInCloud file format and the public encrypted test file are
based on this project. The upstream project is a Go library for processing the
SafeInCloud data format. It is not a repository of the proprietary Windows
client. The Linux application is developed in Rust with GTK4.

## Official Windows application as a compatibility reference

- Provider: SafeInCloud SAS.
- Original product: https://www.safe-in-cloud.com/
- Download instructions:
  https://support.safe-in-cloud.com/portal/en/kb/articles/download
- Original portable version:
  https://www.safe-in-cloud.com/download/SafeInCloud_Portable.zip

The file format and selected Google Drive workflows were also examined using a
locally obtained official Windows file. No public Windows source repository is
claimed as a source. The proprietary application, its decompiled code and its
client configuration are not distributed with this project. Reference files and
fingerprints are documented in [docs/RESEARCH.md](docs/RESEARCH.md).

## EFF Long Wordlist

Electronic Frontier Foundation, created by Joseph Bonneau. The unmodified word
list is distributed under CC BY 4.0. Sources, license link and checksum:
[word list notices](assets/wordlists/README.md).

## Fonts

Atkinson Hyperlegible Next, Spectral and Red Hat Mono are bundled under the SIL
Open Font License 1.1. The complete original license notices are alongside the
font files; see the [font notices](assets/fonts/README.md) for sources.

## Rust dependencies

The libraries used are declared in [Cargo.toml](Cargo.toml); exact versions are
in [Cargo.lock](Cargo.lock). They retain their own licenses and copyright
notices. This project's MIT license does not replace those license terms.
