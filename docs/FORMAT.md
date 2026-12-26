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
| `database/card` | Entry | Direct children only; excluded from the visible list when `template` or `deleted` is `true`. |
| `card/@id`, `card/@title` | ID, title | Missing attributes become empty strings. The ID is used to select and edit the entry. |
| `card/@star` | Favorite | True only when the value equals `true`, ignoring ASCII case; all other values are false. The same rule applies to `template` and `deleted`. |
| `card/field` | Field | Every direct child is read in document order. `@name` and `@type` default to empty strings; leading text is the value. |
| `card/notes` | Notes | Leading text of the first direct `notes` child; missing notes become empty. |
| `database/label` | Label | Direct children only; labels marked `deleted="true"` are excluded. `@id` and `@name` default to empty strings. |
| `card/label_id` | Label membership | Leading text of every direct child is compared with label IDs. |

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
content. Attachments, record merging, ghosts, history semantics and newer
features are not implemented. Serialization does not preserve lexical details
such as quote styles or CDATA boundaries, and a complete official-client
roundtrip is not established; see [WRITING.md](WRITING.md).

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
