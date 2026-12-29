# Experimental encrypted editing

`safeincloud_linux::vault::Vault` keeps XML and the password in process memory. Its
writer generates the documented AES-CBC + PBKDF2-SHA1 + zlib envelope with random
64-byte salts, fresh payload key and fresh IVs, including the payload-key
verification descriptor. It preserves the loaded strategy byte: strategy 1 uses
the low bytes of UTF-16 code units, strategy 2 UTF-8.

`Vault::open(path, password)` validates/decrypts the input; `cards()` returns
ordinary non-template, non-archived and non-deleted cards. `archived_cards()`
returns archived cards that are not deleted or templates, and `trashed_cards()`
returns all deleted cards. `upsert(card_id, title, fields, notes)` edits a card
or creates one when `card_id` is `None` and returns its string ID. Fields are
Rust `Field` values with `name`, `kind` and `value`. Unknown card attributes,
non-field children, XML comments and processing instructions survive serialization.
Existing field attributes and children survive matching by name, then position.
A removed field is intentionally removed. Existing labels remain unchanged.
`delete(card_id)` moves a live card to Trash by setting `deleted="true"` without
changing its archive state. Calling it for a trashed card permanently removes
and wipes the card subtree and leaves a `<ghost>` with the same ID;
the ghost receives `time_stamp` and `first_stamp` values at deletion time.
`empty_trash()` does this for all trashed cards. `archive(card_id)` clears
`deleted` and sets `archived`; `unarchive(card_id)` clears only `archived`;
`restore(card_id)` clears only `deleted`. The GTK client keeps Trash entries
read-only and confirms permanent deletion and Empty Trash. `dirty` records
pending API mutations.

`encrypted()` returns ciphertext without writing disk. `save()` checks
the SHA-256 baseline (`snapshot`), creates an exclusive encrypted timestamped
backup, fsyncs a mode-0600 ciphertext temporary file, checks the baseline again,
atomically replaces the destination and fsyncs its directory. The backup path
is exposed as `last_backup`. A changed file returns an error; no automatic
merge is attempted. The two checks narrow but cannot eliminate a simultaneous
uncooperative writer's race. External synchronization needs an independent
revision check before upload. `mark_saved(exact_encrypted_bytes)` updates the
baseline after successful persistence; it must not be called before that succeeds.
`reload_from_disk()` validates and replaces the in-memory tree after a pull,
refusing when dirty. It retains the current password and refreshes the snapshot.
Dropping the Rust vault wipes its password and XML values. The GUI additionally
replaces its entire process on lock to end GTK copies and background workers.
Unsaved changes cross that boundary only as ciphertext through an anonymous
descriptor and require the master password again. A background sync is
dispatched only after the local save succeeds, so lock cannot forward recovery
with an obsolete disk baseline.

## Experimental Drive reconciliation

When both sides changed, Drive reconciliation requires an encrypted backup
whose digest matches the last confirmed common version. It compares root
`card`, `label` and `ghost` elements by positive canonical integer ID.
Independent changes to existing cards can merge automatically; conflicting
changes to the same item, new items, physical removals, label changes and
card/ghost transitions require an explicit choice of the entire local or Drive
element. The rejected element, including history, attachments and other
undisplayed data, is not merged into the active result. Both original encrypted
versions are retained in the vault directory before the result is saved.

Missing baselines, invalid or duplicate IDs, differing encryption strategies
and database-level opaque changes prevent reconciliation. Structural XML
comparison is conservative and may report a conflict for equivalent
serializations. A changed local ciphertext or Drive ETag invalidates a pending
choice. Upload uses the downloaded ETag and is confirmed against Drive's
checksum; an error leaves encrypted backups and does not advance the prior
baseline. A failed upload may leave the merged result as the local working copy.
These safeguards do not establish compatibility with every official client or
every XML feature.

## Compatibility evidence

Focused dnfile/dncil inspection of the official executable fingerprint already
recorded in RESEARCH.md establishes:

* `XItem.get_TimeStamp` uses `time_stamp`; `get_FirstStamp` falls back from
  `first_stamp` to `prev_stamp` then `time_stamp`.
* The nested XItem `Builder.SetTimeStamp()` uses current Unix milliseconds when
  greater than the old stamp, otherwise old stamp + 2. Its explicit overload
  initializes `first_stamp` with the fallback chain above.
* `MiscUtils.CurrentTimeMillis(true)` uses UTC and `ToMillis` subtracts 1970-01-01.
* XCard's nested `Builder.AddLabel` adds a `<label_id>` with integer text.
* `Builder.SetIsDeleted(true)` sets `deleted="true"`; false removes the attribute.
* `DatabaseAdapter.DeleteCard` calls `AddGhost`, which constructs `<ghost>` with
  the same ID and replaces the item through `PutGhost`. This Linux client
  mirrors that local tombstone behavior when deleting a trashed card; its
  experimental synchronization asks for a choice for card/ghost transitions.

IDs are generated as unused positive signed-32-bit integers, checked across all
root children. Existing IDs are preserved. Inline files with only a `name`
attribute are written as zlib-compressed Base64; unsupported file elements and
other opaque content are retained. External files are not changed. XML lexical
details (quote style, prefixes, declaration layout,
CDATA boundaries) are not preserved. Secret field history is retained unchanged;
a full Windows-compatible history/score calculation is not claimed.

Synthetic/public-fixture tests cover encrypted roundtrip, both Unicode
strategies, metadata preservation, archive and trash lifecycle transitions,
ghost tombstones, locking, encrypted backups, permission mode and external-change
rejection. The upstream public encrypted sample is
read and reserialized; no real user vault is used. The Rust migration additionally
reads Unicode fixtures written by the predecessor Python writer, and the
predecessor reader independently accepts Rust-written strategy-1 and strategy-2
fixtures; see [fixture notes](../tests/fixtures/README.md). No Go toolchain was available
for running the separate upstream decryptor. With a disposable Drive vault,
independent changes to two cards were merged on Linux and confirmed on Android;
a same-card conflict was also resolved on Linux and confirmed on Android. These
are limited scenarios, not comprehensive interoperability tests. Local editing
and synchronization remain experimental and must not be presented as
production-compatible.
