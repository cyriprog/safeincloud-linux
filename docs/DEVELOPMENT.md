# Development and operation

[Deutsch](DEVELOPMENT.de.md)

The application consists of Rust and GTK4. Python, Qt, Electron and a WebView
are not required to run it. Existing encrypted local working copies and the
separately stored Google sign-in remain compatible.

## Requirements

- Rust **1.92** or later, Cargo, rustfmt and Clippy; `rust-toolchain.toml` uses stable.
- GTK4 **4.8** or later, Fontconfig, Gettext (`msgfmt`) and the usual C build tools.

Fedora:

```sh
sudo dnf install gcc pkgconf-pkg-config gtk4-devel fontconfig-devel gettext
```

Ubuntu 24.04 / Debian with GTK4 4.8 or later:

```sh
sudo apt install build-essential pkg-config libgtk-4-dev libfontconfig1-dev gettext
```

Rust can be installed using [rustup](https://rustup.rs/).

### NixOS development environment

The separate NixOS repository provides the `safeincloud` shell. With `direnv`
and `nix-direnv`, it is activated in the project directory:

```sh
direnv allow
```

The versioned `.envrc` expects the NixOS repository at `~/nixos`. If it is
elsewhere, set `NIXOS_FLAKE_DIR` to that directory before running direnv. The
shell provides Rust, GTK4, Fontconfig, rust-analyzer and Xvfb; tool versions
follow the NixOS repository's lockfile. It also exposes the GTK4 settings
schemas needed by the file chooser. Rustup is not required. Reload direnv or
enter a new shell after changes to the NixOS shell; changes to `.envrc` must be
allowed again. Without direnv, start the shell directly from this project
directory:

```sh
nix develop ~/nixos#safeincloud
```

For VS Code, install the Rust Analyzer extension separately and launch the
editor from the activated shell with `code .`. If VS Code is already running,
the direnv extension may be needed instead so that extensions receive the
environment.

## Build and run

```sh
git clone https://github.com/vassiljevnikita-sudo/safeincloud-linux.git
cd safeincloud-linux
cargo build --locked --release
cargo run --locked --release
```

Open a local file:

```sh
target/release/safeincloud-linux --vault /path/to/SafeInCloud.db
```

`--demo` opens only fictional, temporary sample data. In the demo, website
icons can contact the public example websites; the automated `--smoke-test`
check runs without those requests.

```sh
target/release/safeincloud-linux --demo
./scripts/install.sh
```

By default, the installation script writes to `~/.local`. Set another target
with `PREFIX=/target ./scripts/install.sh`. The native program, menu entry,
embedded original fonts and license notices are installed together. The build
path respects `CARGO_TARGET_DIR`.

On Nikita's laptop, the installation remains under
`/data-ssd/codex-artifacts/safeincloud-linux/installed/native/`; the existing
app menu entry and `~/.local/bin/safeincloud-linux` point to the Rust program.
The former Python installation remains locally as a fallback copy.

## Languages

The interface and application messages follow the system locale: French and
German are available, with English as the fallback. Gettext respects the usual
locale variables, including `LC_ALL`, `LC_MESSAGES`, `LANG` and `LANGUAGE`.
Existing vault data is left unchanged; default field names for new entries use
the current language.

The `po/fr.po` and `po/de.po` catalogs contain translations. Cargo compiles
them with `msgfmt` for development runs; `scripts/install.sh` compiles and
installs them under `$PREFIX/share/locale`. Update both catalogs when adding
user-visible messages, including plural forms and named placeholders. Check
their syntax with `msgfmt --check`.

## Complete workflows

- **Unlock:** choose an existing encrypted working copy or local `.db` and
  enter the master password locally.
- **Edit:** select an entry, then choose **Edit**, double-click or press
  Ctrl+E; **Save** updates the same encrypted entry and creates a backup.
- **Passkeys:** entries marked as passkeys have a badge and cannot be edited
  in this interface. Viewing, copying, exporting attachments, favorite,
  archive, restore and delete actions remain available. Creating or using
  passkeys for authentication is not supported.
- **Attachments:** the detail view lists file attachments. Inline files can be
  exported or opened after an explicit export; the destination is plaintext,
  must not already exist and is created with private permissions. An external
  application may keep copies; a crash during export may leave a private
  temporary file in the destination directory. Add, replace or remove inline
  files in the editor; changes are applied only on **Save**. Unsupported and external file
  references are displayed but cannot be changed. Decompressed files are
  limited to 64 MiB, as is the total new data in one edit; the existing
  database limits also apply. Compatibility
  with all official clients and attachment formats is not established.
- **TOTP:** `one_time_password` fields show the current code and its remaining
  validity. Clicking the code or copy button copies the current code. In the
  editor, the original key or URI is visible only while its field has focus.
  Base32 keys and `otpauth://totp` URIs are supported, including SHA1, SHA256
  and SHA512, 6–8 digits and custom periods. Invalid or unsupported values are
  reported without exposing or copying the key. Compatibility with every
  official-client TOTP representation has not been verified.
- **Expiration:** choose **Expiring** in the sidebar to see active entries
  already expired or expiring within 30 days. The view recognizes `expiry`
  fields and matching `date` fields, labels each entry's status and sorts by
  date. Entries are not archived or deleted, and remain editable in place.
  When several valid expiry fields exist, the latest date is used.
- **Generator:** press Ctrl+G or choose **Generate** beside a password field.
  Four modes, adjustable length and explicit application. By default,
  “Memorable” uses six random English words from the EFF word list.
- **Assessment:** local zxcvbn pattern estimate. Displayed crack times use a
  model of 10,000 attempts per second; values over 72 characters are explicitly
  not assessed.
- **Website icons:** fetched directly over HTTPS from the website and its
  declared image hosts, without a central favicon service. Stored URL
  credentials, paths and query parameters are not transmitted. Only the first
  512 KiB of a page are searched for icon links. SVG-only icons and websites
  that are unreachable or refuse access retain the letter placeholder.
- **Lock:** Ctrl+L, **Lock**, or five minutes without input. The application
  replaces the entire session process, including ongoing network work. Pending
  changes are transferred only as encrypted recovery via an anonymous file
  descriptor and require the password again.
- **Copy:** the application's clipboard is cleared after 30 seconds or on
  locking; content copied by other applications in the meantime is preserved.

### Debug XML export

In a debug build (`cargo run --locked`, not the normal release build), unlock
the database and use the debug menu in the toolbar to export redacted XML.
Confirm the warning and choose a local filename. The export reads the
encrypted database currently saved on disk using the unlocked session;
unsaved in-memory changes are excluded. It is unavailable while the database is
locked or synchronization is in progress. After confirmation in the file
chooser, an existing regular file is replaced atomically. The database itself,
its hard links and symbolic-link destinations cannot be replaced. The plaintext
file is created with private permissions (0600 on Linux), including when
replacing a file.

Field values, notes, unknown attributes and text, comments and processing
instruction data are masked, including content in deleted cards, templates and
extensions. Elements named `history` remain present, but all their values and
descendant values are masked, including attributes. Attributes named `history`
are masked too. Outside history, attribute values named `id`, `autofill` and
`color` remain unmasked. These rules include namespaced elements and attributes.
Element and attribute names,
namespace information and processing instruction targets remain.
To help comparison, the export retains recognized card and label IDs and names,
card titles, field names and types, label references, and boolean
visibility/favorite flags. Other attribute values are masked. The export is
indented for readability where this does not change field, note or label
reference text; it describes the XML tree, not the exact original bytes.

**This is not anonymization.** All retained names and values, including XML
attribute names, namespace URIs and processing instruction targets, can
themselves contain secrets or personal information. See
[field history](FORMAT.md#field-history) for the handling of old values.
Review and edit the file
before sharing it, store it securely and delete it when no longer needed. See
[FORMAT.md](FORMAT.md) for what the application reads.

## Google Drive

Without a file argument, the app opens a known encrypted working copy even
offline. After unlocking, Drive is checked in the background. Local changes are
encrypted and saved first. When both sides have changed, experimental
reconciliation can merge independent changes to existing cards; ambiguous
changes require an explicit choice, and unsupported cases stop without a
forced overwrite. The rejected whole-item version remains only in an encrypted
backup, including data not displayed in the choice dialog. See
[WRITING.md](WRITING.md#experimental-drive-reconciliation) for the limitations.

For a new sign-in, choose **Connect Google Drive**. If the original file has
not yet been configured, select the official, locally downloaded
`SafeInCloud.exe`. The application reads only the required client configuration,
does not execute the file, and starts a new browser sign-in with PKCE and a
validated loopback callback. See [GOOGLE_WINDOWS.md](GOOGLE_WINDOWS.md) for
background. Proprietary client configurations are not distributed with the
Linux app.

The existing XDG paths are retained:

- Configuration: `$XDG_CONFIG_HOME/safeincloud-linux/`, or `~/.config/...`.
- Token: `official-google-token.json`, private permissions 0600.
- Original file path: `official-client.json`; Drive file identity: `source.json`.
- Encrypted working copies and backups:
  `$XDG_DATA_HOME/safeincloud-linux/vaults/`, or `~/.local/share/...`.
- Icon cache: session RAM only. Locally embedded fonts may reside in the XDG
  cache as public assets.

## Checks

Locale tests require `fr_FR.UTF-8` to be installed; CI generates it explicitly.
They use `LANGUAGE` to exercise all supported translations.

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --all-targets
cargo run --locked --no-default-features --example session-boundary
```

The core library can be checked without GTK development libraries:

```sh
cargo test --locked --no-default-features --lib
```

For the native interface on a separate test display, also install `xvfb` or
Fedora's `xorg-x11-server-Xvfb`:

```sh
cargo build --locked
xvfb-run -a env GDK_BACKEND=x11 GSK_RENDERER=cairo G_DEBUG=fatal-criticals \
  target/debug/safeincloud-linux --smoke-test
```

The focused password-entry regression test requires an active graphical window.
Run it on a desktop or a virtual display with a window manager, with GTK
warnings treated as fatal:

```sh
G_DEBUG=fatal-warnings cargo test --locked --bin safeincloud-linux \
  wrong_password_keeps_entry_usable -- --ignored
```

The GTK check opens both file chooser modes, operates the editor and generator
with fictional data, and checks saving, reopening, copying and locking. The
separate process test checks the actual `exec`: the old heap and worker
disappear, and encrypted pending changes require the master password again.
Drive tests use synthetic responses from a local test server, not real tokens or
user files.

Independent Android and Linux card changes have been reconciled on Linux and
confirmed on Android through a disposable Drive vault. One manual same-card
conflict resolution was also confirmed on Android. A complete round trip of
all XML features with official clients remains unverified; see
[WRITING.md](WRITING.md) and [FORMAT.md](FORMAT.md).
