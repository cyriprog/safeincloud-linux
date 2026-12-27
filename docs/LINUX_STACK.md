# Linux architecture

[Deutsch](LINUX_STACK.de.md)

SafeInCloud Linux is a native desktop application in **Rust with GTK4**.
GTK4 provides the widgets and Linux desktop integration; the application
requires GTK4 4.8 or later. libadwaita is not required.

## One shared application core

Vault processing, local storage and Google Drive synchronization belong to the
Rust application. The interface brings these functions together in one workflow.
Normal startup requires neither Python nor Qt, a WebView, Wine or a running
Windows application.

The vault remains in the existing encrypted SafeInCloud file format. The
[format documentation](FORMAT.md) describes the observed envelope and the
limits of interoperability. This project did not create the format; its
[sources and licenses](../THIRD_PARTY_NOTICES.md) remain available.

The locally obtained official Windows file is a separate interoperability
reference for Google sign-in. It is not part of the Linux interface and is not
included. The background is documented in the
[Google/Windows protocol observations](GOOGLE_WINDOWS.md).

## Source layout

- [`src/vault/`](../src/vault/) contains vault types, expiration, format
  handling, XML, local storage, redacted export and reconciliation. Its
  internal modules do not change the on-disk format.
- [`src/sync/`](../src/sync/) groups Google Drive discovery and synchronization,
  OAuth, the Windows-client configuration reader and private storage helpers.
- [`src/services/`](../src/services/) holds translations, password utilities,
  website icons and process/session handling.
- [`src/ui/`](../src/ui/) implements the GTK interface; [`src/main.rs`](../src/main.rs)
  is the application entry point.

The public library paths follow these domains: `safeincloud_linux::vault`,
`safeincloud_linux::sync` and `safeincloud_linux::services`.

## Data and lifetime

Decrypted data is needed only for the open session. Masking, the clipboard,
locking and handling pending changes must be considered as a single workflow.
Rust alone does not guarantee complete removal of secrets from the GUI,
operating system, clipboard or swap.

Local storage and synchronization use encrypted vault data. A successful local
write and a successful cloud upload are separate states. A conflict must not
silently overwrite another person's changes. The existing CBC file format does
not cryptographically authenticate the entire content.

## Development and verification

Cargo manages the build and Rust dependencies. The CI workflow installs GTK4
development libraries and checks formatting, Clippy, tests and a release build.
See [Development and operation](DEVELOPMENT.md) for startup, setup and the
specific check commands.

Tests using synthetic vaults and mocked network responses prove only the paths
tested. They do not replace evidence of compatibility for every feature of the
official client or a live test with a Google account. Performance claims require
measurements of startup, unlocking, list construction and synchronization on
the target machine.
