# Observed SafeInCloud envelope

This describes interoperability observations, not a complete vendor specification.
Little-endian 16-bit magic is `0x0505`, followed by a strategy byte.
Each array below is encoded as one unsigned length byte plus exactly that many
bytes. The remaining file after the final header array is the encrypted payload.

1. Magic (2 bytes), strategy (1 byte).
2. Password salt (array).
3. Outer AES IV (array, 16 bytes).
4. Payload-key verification salt (array).
5. Encrypted key descriptor (array, CBC block-aligned).
6. Encrypted payload (remainder, CBC block-aligned).

Outer key: PBKDF2-HMAC-SHA1(password bytes, password salt, 10000, 32 bytes).
AES-256-CBC decrypts the descriptor. The descriptor contains three arrays:
payload IV, payload AES key, and a key-verification value.
When the verification value is present it must equal
PBKDF2-HMAC-SHA1(payload key, verification salt, 1000, 32 bytes).
Some public synthetic upstream files omit the verification value; this reader
accepts that empty legacy variant too. This value checks the key, not the payload;
it is not a MAC or proof of authenticity.

Decrypt the remaining payload using its AES key and IV. Its plaintext begins with
a zlib stream whose output is an XML `<database>` document. Existing Go code stops
at the zlib end marker and ignores the following CBC padding; this reader follows
that behavior. It does not claim to validate every padding byte.

## Password encoding: a material difference from the Go library

The official .NET `DatabaseCipher.GetStrategy` selects `Version1Strategy` when the
byte is 1, otherwise `Version2Strategy`. Their observed `GetPasswordBytes` methods:

- Strategy 1: obtain UTF-16 code units, convert each to a byte (low 8 bits only).
  Rust equivalent: `password.encode_utf16().map(|unit| unit as u8).collect::<Vec<_>>()`.
- Strategy 2: UTF-8 bytes.

The inspected writer emits strategy 1. The upstream Go reader always uses UTF-8,
which differs for non-ASCII passwords. This project handles 1 and 2 explicitly,
and rejects other values instead of copying the official catch-all dispatch.
Unicode cases are tested with independently constructed envelopes, but not yet
against a Unicode vault created by a running official client.

## XML interpreted by this application

The XML is UTF-8 and has one unnamespaced `<database>` document element. The
reader does not require a version attribute or select an XML schema version.
The following describes the current implementation, not a complete vendor
specification. The [indicative XSD](safeincloud-xml.xsd) records the known names
while allowing unknown content.

| Location | Read as | Behavior |
| --- | --- | --- |
| `database/card` | Entry | Direct children only. The ordinary list excludes cards with `template`, `deleted` or `archived` set to `true`. |
| `card/@id`, `card/@title` | ID, title | Missing attributes become empty strings. The ID is used to select and edit the entry. |
| `card/@type` | Passkey marker | The exact value `passkey` identifies a passkey card. Such cards cannot be edited in the Linux interface. |
| `card/@star` | Favorite | True only when the value equals `true`, ignoring ASCII case; all other values are false. |
| `card/@template`, `@deleted`, `@archived` | Lifecycle flags | True only when the value equals `true`, ignoring ASCII case; all other values are false. |
| `card/field` | Field | Every direct child is read in document order. `@name` and `@type` default to empty strings; leading text is the value. |
| `card/notes` | Notes | Leading text of the first direct `notes` child; missing notes become empty. |
| `database/label` | Label | Direct children only; labels marked `deleted="true"` are excluded. `@id` and `@name` default to empty strings. |
| `card/label_id` | Label membership | Leading text of every direct child is compared with label IDs. |

`Vault::archived_cards()` returns non-template archived cards that are not
deleted. `Vault::trashed_cards()` returns every deleted card, including a card
that is also archived or marked as a template. These collections back the
Archives and Trash views; the ordinary `cards()` view excludes both archived
and deleted entries.

Only unprefixed elements without a namespace are recognized as the names above.
Leading text means text and CDATA before the first child element, concatenated;
comments and processing instructions do not contribute. Text after the first
child element is not included in the displayed field, note or label ID.

The detail view initially shows field values of type `login`, `email`, `website`
or `url`, ignoring case; other types, including `password`, `pin`, `secret` and
unknown types, are initially hidden. A `password` field also receives a strength
estimate. The editor has its own visibility behavior. Types are otherwise
preserved as strings; this is not an exhaustive list of vendor field types.

For example, this is fictional data:

```xml
<database>
  <label id="7" name="Work"/>
  <card id="42" title="Example" star="true">
    <field name="Login" type="login">user@example.test</field>
    <field name="Password" type="password">example-only</field>
    <label_id>7</label_id>
    <notes>Example note</notes>
  </card>
</database>
```

Unknown elements, namespaced extensions, attributes, comments and processing
instructions are retained when editing, rather than interpreted as known
content. Inline file attachments with only a `name` attribute and text content
are decoded as Base64 (including whitespace) followed by zlib. Their
decompressed size is limited to 64 MiB, and the existing database limits also
apply. Other file representations are shown as unsupported and preserved
without modification. The total new attachment data staged in one edit is
also limited to 64 MiB. Images and history remain opaque. Permanent deletion
wipes the removed card subtree in memory and leaves a `<ghost>` tombstone with the same ID and
deletion-time `time_stamp`/`first_stamp` values. Experimental synchronization
selects whole items and requires explicit choices for card/ghost transitions;
see [WRITING.md](WRITING.md). Serialization does
not preserve lexical details such as quote styles or CDATA boundaries, and a
complete official-client roundtrip is not established; see
[WRITING.md](WRITING.md).

### Observations from the Windows client

The following describes the .NET IL of the Windows executable identified in
[Field history](#field-history), not a complete vendor specification or a list
of features implemented by this Linux client. Ghidra located the methods, but
its x86 decompilation is not reliable for this managed executable; the method
bodies were inspected as .NET IL.

The two envelope strategies described above are not evidence of two XML schema
versions. The inspected `XDatabase.Parse` expects an unnamespaced `<database>`
root. The Windows client has two XML export paths, both using that root and
`XDatabase.Export`:

- A full-database export serializes the current XML document.
- A selected-cards export creates a new document containing the selected cards
  and the corresponding labels found in the label list. It does not establish
  that every other root item is included.

These are different export scopes, not demonstrated distinct XML formats.
Unlike this project's redacted debug export, the inspected Windows export
methods serialize the document without redaction; treat their output as
sensitive plaintext. External files may be referenced rather than included.

The getters in the inspected executable recognize at least:

| Location | Observed Windows interpretation |
| --- | --- |
| Root item `@id`, `@time_stamp`, `@first_stamp`, `@prev_stamp` | `XItem` reads an integer ID and integer timestamps. A zero or missing `first_stamp` falls back to `prev_stamp`, then `time_stamp`. |
| `card/@type`, `@title`, `@symbol`, `@color` | Strings defaulting respectively to `card`, empty, `default` and `gray`. |
| `card/@star`, `@template`, `@deleted`, `@archived` | Boolean flags defaulting to false. The inspected boolean reader recognizes the exact string `true`. |
| `card/@template_id`, `@autofill` | An integer template ID, defaulting to zero, and an autofill setting: absent or empty is unspecified; `on` is true, other nonempty values false. |
| `card/field`, `image`, `file`, `label_id`, `notes`, `custom_icon` | Direct children. The first notes and custom icon are read; fields, images, files and label IDs are collections. Label IDs are integers; zero, invalid and duplicate values are omitted by the Windows getter. |
| `field/@name`, `@type`, `@password`, `@autofill`, `@score`, `@history` | Name defaults to empty and type to `text`. When `password="true"`, Windows treats the field as type `password` regardless of `type`. Autofill and score are field metadata; history is described below. |
| `label/@name`, `@type`, `@color`, `@pin_to_top` | Strings defaulting to empty and a boolean pin flag defaulting to false. |
| `card/image`, `card/custom_icon`, `card/file` | Image and icon values are read as Base64 bytes. An inline file has a `name` attribute and is read as Base64 followed by zlib decompression; files can instead have external references. This does not describe the external file format. |

`XField` recognizes types including `text`, `password`, `pin`, `secret`,
`binary`, `login`, `application`, `email`, `number`, `one_time_password`,
`expiry` and `date`; other types may exist. Its `IsHidden` getter identifies
password, PIN and secret fields. For a `text` field, Windows also infers an
email, website or phone value type in some cases.

The inspected `XCard.IsPasskey` getter compares `type` with the exact string
`passkey`. `PasskeyCardUtils.IsPasskeyCard` additionally excludes deleted,
archived and template cards and cards with autofill explicitly disabled. The
Linux interface uses the type marker alone so that archived and deleted
passkey cards remain identified and protected from editing.

The Linux reader treats fields marked `password="true"` as passwords regardless
of their stored type, including in the detail view, editor, search and website
icon lookup, except that `one_time_password` fields show a generated TOTP code
and edit the underlying key. The original type and password flag are preserved
when saving. The debug export masks field values regardless of their type.

Windows reads an element's string value through `XElement.Value`, whereas this
Linux reader displays only leading text before the first child element. The
Windows observations above do not establish which elements or attributes are
mandatory, all valid values, or compatibility with other client versions.

A user-provided disposable vault created with an official client contained
three inline files, including an empty file and wrapped Base64. The Linux client
read them, then wrote a separate copy with one addition, one replacement and
one removal. The user confirmed that the official client could open the copy
and read the added, replaced and remaining files. The client version was not
recorded; this is a limited interoperability check, not a complete specification.

#### Expiry dates

In the inspected Windows IL, an `XCard` recognizes a non-empty field of type
`expiry`. It also recognizes a field of type `date` when its name matches the
client's expiry-name matcher. The observed name fragments are `expir`,
`ablauf`, `scade`, `исте[чк]` and `vervalt`. If a card has multiple recognized
fields, the client uses the one with the highest positive `score`.

`ExpiryUtils` accepts a four-digit year, month/year with `-`, `/` or `.`,
day/month/year with those separators, year-month-day, and a Korean-style date.
Two-digit years below 70 map to 2000–2069; 70–99 map to 1970–1999. Ambiguous
day/month order is resolved using valid month/day ranges and then the Windows
client's current date locale. A year-only value expires on December 31; a
month/year value expires on the month's last day. Parsed dates expire at
23:59:59 on that date. Invalid or empty values do not produce an expiry time.

The Windows `IsExpired` getter is true only when the computed expiry time is
earlier than the current time. `IsExpiring` requires a future expiry earlier
than the current time plus the configured number of days; a zero value uses a
30-day calculation fallback. The preferences offer **Never** and 15, 30, 45,
60, 75 or 90 days. A startup warning is disabled for **Never** and is shown
when the set of expiring cards changes; its action opens the special expiring
label. The expired-card action displays a warning. These observations do not
establish a separate built-in list of expired cards.

This Linux client uses a non-destructive combined view instead of the Windows
warning workflow. Its fixed 30-day approaching window and date interpretation
are documented in [Development and operation](DEVELOPMENT.md).
On Linux, dates end at 23:59:59 in the system's local timezone. When multiple
valid expiry fields exist, the Linux view uses the latest date; this can differ
from the Windows client's score-based selection.

#### Archive and trash behavior

The inspected Windows IL treats `archived` and `deleted` as separate Boolean
card attributes. The project owner reports the same workflow in the Android
client. Both flags default to false; the Windows builder writes `true` when
setting a flag and removes its attribute when clearing it.

The built-in card lists apply distinct predicates:

- The ordinary list excludes deleted cards, templates and archived cards.
- Archives contains cards with `archived="true"` that are neither deleted nor
  templates.
- Trash contains cards with `deleted="true"`, including cards that may also
  have `archived="true"`.

The observed transitions are:

- Deleting a card not already in Trash sets `deleted="true"` and leaves its
  archive state unchanged.
- Restoring clears `deleted`; it does not change `archived`. A previously
  archived card therefore returns to Archives.
- Archiving clears `deleted` and sets `archived="true"`. The Windows client
  permits this action from Trash, moving that card directly to Archives.
- Unarchiving clears `archived` without changing `deleted`.
- Deleting a card already in Trash, or emptying Trash, removes the card content
  and replaces it with a `<ghost>` carrying the same ID. The ghost is a
  synchronization tombstone, not the card's previous content.

These are observations of the inspected Windows executable, with the Android
workflow confirmed by the project owner; they are not a complete vendor
specification. The Linux client now provides separate ordinary, Archives and
Trash views and implements these flag transitions. Trash entries are read-only;
restoring or archiving them clears `deleted`, and permanent deletion leaves a
same-ID ghost. Permanent deletion and Empty Trash require confirmation.
Experimental synchronization does not infer a winner for card/ghost
transitions; see [WRITING.md](WRITING.md).

### Field history

`history` can contain previous field data, including old passwords and other
secrets. It is distinct from the current field value. In observed files, a
field's `history` **attribute** contains a JSON object whose keys and values
are strings. The keys are decimal numbers, and values can be empty.

For example, the following field is entirely fictional:

```xml
<field name="Password" type="password" history="{&#xD;&#xA;  &quot;1700000000000&quot;: &quot;&quot;,&#xD;&#xA;  &quot;1700000060000&quot;: &quot;old\\value&amp;example&quot;&#xD;&#xA;}">current-example</field>
```

First decode the XML attribute, then parse the resulting JSON:

```json
{
  "1700000000000": "",
  "1700000060000": "old\\value&example"
}
```

XML character references encode the line breaks, quotes and ampersand; JSON
escaping encodes the backslash in the old value. The decoded old value contains
one backslash. The field's text, `current-example`, is its current value, not
part of the history object.

In a controlled test with SafeInCloud Android 27.18.22, a password was set and
then changed. Its history contained an empty string at `1798330316019`
(2026-12-27 01:11:56 CET) and a nonempty string, different from the current
password, at `1798330391104` (01:13:11 CET). These Unix-millisecond timestamps
are consistent with the reported times of the two changes and suggest that a
key records when the corresponding previous value was replaced. A login field
in the same test also had a history entry with an empty value. Android was also
observed to display and allow deletion of field history.

Inspection of the .NET IL in a Windows `SafeInCloud.exe` (SHA-256
`d654b65740161ea1455730a419709301eae70562be1a1134129d727a92c5d9b0`)
provides further evidence:

- `XHistory` parses the attribute as a JSON object. If parsing fails, the
  exception is logged and an empty object is used.
- The history-aware `XField.Builder.SetValue` adds the old value when it differs
  from the new one. The examined password-update paths supply the replacement
  time as Unix milliseconds in UTC. Another `SetValue` overload does not update
  history, so not every change necessarily follows the history-aware path.
- `XHistory.Put` leaves an existing entry unchanged if its key already exists.
  The insertion method examined does not impose a retention limit.
- `XHistory.Values` sorts numeric keys in descending order and excludes null or
  empty values from the displayed list. The history remains removable through
  the Windows interface.

The Android test is consistent with these findings, but does not independently
establish every internal rule. The Windows findings apply to the inspected
executable and may not apply to other versions. macOS and iOS have not been
verified.

This client treats the `history` attribute as opaque: it retains it when
editing a retained field but does not display, interpret, recalculate or
update it. Removing a field also removes its history. The application reads
only the leading text of a field for display; nested `<history>` elements, if
present, do not contribute to that value. Their vendor representation has not
been established and is also treated as opaque; the
[indicative XSD](safeincloud-xml.xsd) leaves their structure open.

In the debug export, history elements remain present, but all their text,
CDATA, attribute values and descendant content are masked. This includes
namespaced history elements and overrides the usual exceptions for `id`,
`autofill` and `color` inside history. Attributes named `history` are masked
too. The encrypted source retains the original history unchanged.

### Parser and schema limits

The encrypted file is limited to 32 MiB and the decompressed XML to 64 MiB.
The XML parser rejects DTDs and entity declarations, more than 250,000 elements,
and nesting deeper than 128 levels. It checks well-formedness and the root name,
but does **not** validate against the XSD.

The XSD is deliberately permissive: known attributes are optional strings and
wildcards admit extensions, mixed content and arbitrary ordering. Its global
declarations also allow known names such as `<card>` as a document root in an
XSD validator, although the application requires `<database>`. It does not
enforce resource limits or the UI's direct-child and leading-text rules. A
successful schema validation therefore neither proves that the application
will accept a file nor that it will display all its content.

For a redacted diagnostic export from a debug build, see
[Development and operation](DEVELOPMENT.md#debug-xml-export). The export is
plaintext and is not an anonymization guarantee.
