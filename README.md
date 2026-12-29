# SafeInCloud Linux

[Deutsch](README.de.md)

An unofficial Linux client for the [SafeInCloud](https://www.safe-in-cloud.com/)
password manager, written in Rust with GTK4. It opens an existing encrypted
SafeInCloud vault, locally or from Google Drive, lets you search and edit
entries, and generates new passwords. This independent project is not affiliated
with SafeInCloud SAS.

![SafeInCloud Linux with fictional sample data](docs/images/ui-preview.png)

The image shows the demo with fictional sample data.

## Try it

Requirements: Rust 1.92 or later with Cargo, GTK4 4.8 or later, Fontconfig,
Gettext and the usual C build tools.

```sh
# Fedora
sudo dnf install gcc pkgconf-pkg-config gtk4-devel fontconfig-devel gettext
# Ubuntu 24.04 / Debian with GTK4 4.8 or later
sudo apt install build-essential pkg-config libgtk-4-dev libfontconfig1-dev gettext
```

Build and launch the demo:

```sh
git clone https://github.com/vassiljevnikita-sudo/safeincloud-linux.git
cd safeincloud-linux
cargo build --locked --release
target/release/safeincloud-linux --demo
```

`--demo` opens only fictional, temporary sample data. The demo contacts public
example websites to retrieve their icons. To open your own file, run
`target/release/safeincloud-linux --vault /path/to/SafeInCloud.db`.
`./scripts/install.sh` installs the program and its menu entry in `~/.local`.
See [Development and operation](docs/DEVELOPMENT.md) for Google Drive, checks
and complete workflows.

The interface follows the system language for French and German and otherwise
uses English. Existing vault content is not translated.

## Status and limitations

Experimental (version 1.0.0). Known limitations:

- The Rust port has not been tested writing to a real Drive file.
- A complete round trip of all XML features with the current Windows
  application has not been established ([WRITING.md](docs/WRITING.md),
  [FORMAT.md](docs/FORMAT.md)). Inline file attachments can be edited; external
  attachments and unknown XML elements are preserved but not interpreted.
- Google Drive sign-in requires the official `SafeInCloud.exe` downloaded
  locally. The application reads only its client configuration and does not
  execute it ([GOOGLE_WINDOWS.md](docs/GOOGLE_WINDOWS.md)).
- No external security audit has been performed.

## Technology

Rust (edition 2021) with gtk4-rs for the interface. The vault remains in the
SafeInCloud format (AES-CBC, PBKDF2-SHA1, zlib), which the application reads and
writes itself. Google Drive uses OAuth with PKCE and `reqwest` with rustls;
password strength is assessed locally with zxcvbn. GitHub Actions CI checks
formatting, Clippy, tests, a GTK interface test under Xvfb, and the release
build. See the [Linux architecture](docs/LINUX_STACK.md) and
[format documentation](docs/FORMAT.md).

## My role

Nikita Vassiljev ([GitHub](https://github.com/vassiljevnikita-sudo)). I created
this project and built it with AI coding agents. Their instructions are in
[AGENTS.md](AGENTS.md). I vibe-coded the entire project in one night because I
missed my password manager on Linux. It works like the native Windows version,
which was all that mattered to me.

## Attribution and license

The format implementation and public test file are based on
[Max Schmitt's golang-safe-in-cloud](https://github.com/mxschmitt/golang-safe-in-cloud)
([reference revision 8819e485](https://github.com/mxschmitt/golang-safe-in-cloud/tree/8819e485adaa349c404735509dae0540534b6ac3),
Copyright © 2017 Max Schmitt, MIT). The complete original license text remains
in [THIRD_PARTY_LICENSE](THIRD_PARTY_LICENSE). The proprietary Windows
application is a separate interoperability reference and is not included.
See the [third-party notices](THIRD_PARTY_NOTICES.md) for other sources and licenses.

The project's own code is under the MIT license ([LICENSE](LICENSE)).

## For coding agents

The glossary, design philosophy and working principles for agents are in
[AGENTS.md](AGENTS.md).
