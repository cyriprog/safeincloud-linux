use super::*;
use std::fs;

#[test]
fn reads_unicode_envelopes_written_by_the_predecessor_implementation() {
    let expected = include_bytes!("../tests/fixtures/interop.xml");
    for data in [
        include_bytes!("../tests/fixtures/python-v1-unicode.bin").as_slice(),
        include_bytes!("../tests/fixtures/python-v2-unicode.bin").as_slice(),
    ] {
        assert_eq!(
            decrypt(data, "päss🔒-Interop").unwrap().as_slice(),
            expected
        );
    }
}

const XML: &[u8] = br#"<?before preserve?><database future="yes" xmlns:x="urn:future"><!--keep--><label id="9" name="Home"/><card id="7" title="Old" time_stamp="123" future="x" star="true"><field name="Secret" type="password" unknown="yes" x:unknown="also"><![CDATA[fake]]><extra foo="bar"/></field><notes>old</notes><label_id>9</label_id><image opaque="yes"/></card><unknown a="b"/></database><!--after-->"#;
const PASSWORD: &str = "päss🔒";

fn field(value: &str) -> Field {
    Field {
        name: "Secret".into(),
        kind: "password".into(),
        password: false,
        value: value.into(),
    }
}
fn fixture() -> &'static [u8] {
    include_bytes!("../tests/fixtures/upstream-demo.db")
}

#[test]
fn expiry_dates_use_the_end_of_the_validity_period() {
    assert_eq!(
        parse_expiry_date("2024", false),
        expiry_at_end_of_day(2024, 12, 31)
    );
    assert_eq!(
        parse_expiry_date("2/24", false),
        expiry_at_end_of_day(2024, 2, 29)
    );
    assert_eq!(
        parse_expiry_date("31/12/69", false),
        expiry_at_end_of_day(2069, 12, 31)
    );
    assert_eq!(
        parse_expiry_date("01/01/70", false),
        expiry_at_end_of_day(1970, 1, 1)
    );
    assert_eq!(
        parse_expiry_date("04/13/2025", false),
        expiry_at_end_of_day(2025, 4, 13)
    );
    assert_eq!(
        parse_expiry_date("05/06/2025", true),
        expiry_at_end_of_day(2025, 6, 5)
    );
    assert_eq!(
        parse_expiry_date("2024-02-29", false),
        expiry_at_end_of_day(2024, 2, 29)
    );
    assert_eq!(
        parse_expiry_date("24. 2. 29.", false),
        expiry_at_end_of_day(2024, 2, 29)
    );
    assert_eq!(parse_expiry_date("2023-02-29", false), None);
    assert_eq!(parse_expiry_date("13/2024", false), None);
    assert_eq!(parse_expiry_date("", false), None);
}

#[test]
fn expiry_dates_end_at_235959_in_the_local_timezone() {
    let expires_at = expiry_at_end_of_day(2024, 3, 31).unwrap();
    let seconds = libc::time_t::try_from(expires_at.div_euclid(1_000)).unwrap();
    // SAFETY: every field of libc::tm admits a zero value.
    let mut local = unsafe { std::mem::zeroed::<libc::tm>() };
    // SAFETY: both pointers are valid and localtime_r initializes the output.
    assert!(!unsafe { libc::localtime_r(&seconds, &mut local) }.is_null());
    assert_eq!(
        (local.tm_year + 1900, local.tm_mon + 1, local.tm_mday),
        (2024, 3, 31)
    );
    assert_eq!((local.tm_hour, local.tm_min, local.tm_sec), (23, 59, 59));
}

#[test]
fn expiry_status_uses_strict_expiry_and_thirty_day_boundaries() {
    assert_eq!(
        expiration_status(999, 1_000),
        Some(ExpirationStatus::Expired)
    );
    assert_eq!(expiration_status(1_000, 1_000), None);
    assert_eq!(
        expiration_status(1_000 + 30 * MILLIS_PER_DAY - 1, 1_000),
        Some(ExpirationStatus::Expiring)
    );
    assert_eq!(expiration_status(1_000 + 30 * MILLIS_PER_DAY, 1_000), None);
}

#[test]
fn expiring_cards_include_all_expiry_fields_but_not_inactive_cards() {
    let xml = br#"<database>
        <card id="expired" title="Expired"><field name="Expiry" type="expiry">12/2023</field></card>
        <card id="upcoming" title="Upcoming"><field name="Expiration date" type="date">03/2024</field></card>
        <card id="multiple" title="Multiple"><field name="Expiry" type="expiry">12/2023</field><field name="Ablaufdatum" type="date">03/2024</field></card>
        <card id="far" title="Far"><field name="Expires" type="expiry">06/2024</field></card>
        <card id="archived" title="Archived" archived="true"><field name="Expiry" type="expiry">03/2024</field></card>
        <card id="deleted" title="Deleted" deleted="true"><field name="Expiry" type="expiry">03/2024</field></card>
        <card id="template" title="Template" template="true"><field name="Expiry" type="expiry">03/2024</field></card>
        <card id="secret" title="Secret"><field name="Expiry" type="expiry" password="true">03/2024</field></card>
        <card id="invalid" title="Invalid"><field name="Expiry" type="expiry">not a date</field></card>
        </database>"#;
    let vault =
        Vault::from_encrypted("unused", &encrypt(xml, PASSWORD, 2).unwrap(), PASSWORD).unwrap();
    let now = expiry_at_end_of_day(2024, 3, 15).unwrap() - MILLIS_PER_DAY + 1_000;
    let cards = vault.expiring_cards_at(now);
    assert_eq!(
        cards
            .iter()
            .map(|card| card.id.as_str())
            .collect::<Vec<_>>(),
        ["expired", "upcoming", "multiple"]
    );
    assert_eq!(
        cards[0].expiration.unwrap().status,
        ExpirationStatus::Expired
    );
    assert_eq!(
        cards[1].expiration.unwrap().status,
        ExpirationStatus::Expiring
    );
    assert_eq!(
        cards[2].expiration.unwrap().status,
        ExpirationStatus::Expiring
    );
}

#[test]
fn public_upstream_fixture_and_wrong_password() {
    let mut vault = Vault::from_encrypted("unused.db", fixture(), "foobar").unwrap();
    assert!(children(vault.root(), "card")
        .any(|c| c.attributes.get("id").is_some_and(|id| id == "101")));
    assert!(vault.labels().iter().any(|l| l.name == "Geschäftlich"));
    let count = vault.cards().len();
    assert!(count > 0);
    let visible_id = vault.cards()[0].id.clone();
    vault.set_favorite(&visible_id, true).unwrap();
    let saved = vault.encrypted().unwrap();
    assert_eq!(
        Vault::from_encrypted("unused.db", &saved, "foobar")
            .unwrap()
            .cards()
            .len(),
        count
    );
    assert!(decrypt(fixture(), "wrong").is_err());
}

#[test]
fn legacy_unicode_bytes_match_utf16_code_units() {
    assert_eq!(&*password_bytes(PASSWORD, 1), &[112, 228, 115, 115, 61, 18]);
    assert_eq!(&*password_bytes(PASSWORD, 2), PASSWORD.as_bytes());
    for version in [1, 2] {
        let encrypted = encrypt(XML, PASSWORD, version).unwrap();
        assert_eq!(decrypt(&encrypted, PASSWORD).unwrap(), XML);
        let vault = Vault::from_encrypted("unused", &encrypted, PASSWORD).unwrap();
        let saved = vault.encrypted().unwrap();
        assert_eq!(saved[2], version);
        assert_ne!(saved, vault.encrypted().unwrap());
    }
}

#[test]
fn editing_preserves_unknown_xml_and_membership() {
    let original = encrypt(XML, PASSWORD, 2).unwrap();
    let mut vault = Vault::from_encrypted("unused", &original, PASSWORD).unwrap();
    vault
        .upsert(Some("7"), "New", &[field("new-secret")], "new notes")
        .unwrap();
    let encrypted = vault.encrypted().unwrap();
    let xml = String::from_utf8(decrypt(&encrypted, PASSWORD).unwrap()).unwrap();
    for fragment in [
        "<!--keep-->",
        "<?before preserve?>",
        "<!--after-->",
        "future=\"yes\"",
        "future=\"x\"",
        "unknown=\"yes\"",
        "x:unknown=\"also\"",
        "<extra",
        "<image",
        "<unknown",
        "first_stamp=\"123\"",
    ] {
        assert!(
            xml.contains(fragment),
            "Missing preserved XML fragment: {fragment}"
        );
    }
    let reopened = Vault::from_encrypted("unused", &encrypted, PASSWORD).unwrap();
    let card = &reopened.cards()[0];
    assert_eq!(card.title, "New");
    assert_eq!(card.fields[0].value, "new-secret");
    assert_eq!(card.notes, "new notes");
    assert_eq!(card.label_ids, ["9"]);
    assert!(card.favorite);
    let root = reopened.root();
    let card = root.get_child("card").unwrap();
    assert!(attr(card, "time_stamp").parse::<u128>().unwrap() > 123);
}

#[test]
fn password_attribute_controls_effective_type_and_survives_editing() {
    let xml = br#"<database><card id="7" title="Test"><field name="Login" type="login" password="true">secret</field><field name="Website" type="website" password="TRUE">https://example.invalid</field><field name="Plain" type="email" password="false">public</field><field name="Missing" type="url">public</field></card></database>"#;
    let mut vault =
        Vault::from_encrypted("unused", &encrypt(xml, PASSWORD, 2).unwrap(), PASSWORD).unwrap();
    let card = vault.cards().remove(0);
    assert_eq!(
        card.fields
            .iter()
            .map(Field::effective_kind)
            .collect::<Vec<_>>(),
        ["password", "password", "email", "url"]
    );
    vault.upsert(Some("7"), "Edited", &card.fields, "").unwrap();
    let saved = vault.encrypted().unwrap();
    let reopened = Vault::from_encrypted("unused", &saved, PASSWORD).unwrap();
    let fields = &reopened.cards()[0].fields;
    assert_eq!(
        fields.iter().map(|f| f.kind.as_str()).collect::<Vec<_>>(),
        ["login", "website", "email", "url"]
    );
    assert_eq!(
        fields.iter().map(|f| f.password).collect::<Vec<_>>(),
        [true, true, false, false]
    );
    let nodes: Vec<_> =
        children(children(reopened.root(), "card").next().unwrap(), "field").collect();
    assert_eq!(attr(nodes[0], "password"), "true");
    assert_eq!(attr(nodes[2], "password"), "false");
    assert!(!nodes[3].attributes.contains_key("password"));
}

#[test]
fn namespaced_extensions_cannot_collide_with_known_elements() {
    let xml = br#"<database xmlns:x="urn:extension"><x:card id="7" title="Extension"/><card id="7" title="Original"><x:field name="Secret" x:data="opaque">extension field</x:field><field name="Secret" type="password">original</field><x:notes>extension note</x:notes><notes>original note</notes></card><x:label id="9" name="Extension"/></database>"#;
    let mut vault =
        Vault::from_encrypted("unused", &encrypt(xml, PASSWORD, 2).unwrap(), PASSWORD).unwrap();
    assert_eq!(vault.cards().len(), 1);
    assert!(vault.labels().is_empty());
    vault
        .upsert(Some("7"), "Edited", &[field("edited value")], "edited note")
        .unwrap();
    let encrypted = vault.encrypted().unwrap();
    let reopened = Vault::from_encrypted("unused", &encrypted, PASSWORD).unwrap();
    assert_eq!(reopened.cards()[0].fields.len(), 1);
    assert_eq!(reopened.cards()[0].fields[0].value, "edited value");
    assert_eq!(reopened.cards()[0].notes, "edited note");
    let saved_xml = String::from_utf8(decrypt(&encrypted, PASSWORD).unwrap()).unwrap();
    assert!(saved_xml.contains("extension field"));
    assert!(saved_xml.contains("extension note"));
    assert!(saved_xml.contains("title=\"Extension\""));
    assert!(saved_xml.contains("x:data=\"opaque\""));
}

#[cfg(debug_assertions)]
#[test]
fn debug_export_redacts_saved_document_without_changing_the_open_vault() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("vault.db");
    let destination = directory.path().join("diagnostic.xml");
    let xml = br#"<?before private-pi?><database xmlns:x="urn:test" private="root-secret">
        <!--private-comment--><label id="9" name="Work" deleted="false"/>
        <card id="7" title="Saved title" star="true" private="card-secret">
          <field name="Password" type="password" extra="attribute-secret"><![CDATA[password-secret]]><history value="history-secret">old-secret</history>tail-secret</field>
          <field name="PIN" type="PIN">pin-secret</field>
          <field name="Secret" type="secret">secret-value</field>
          <field name="Login" type="login">login-secret</field>
          <field name="Whitespace" type="password">  </field>
          <field name="Whitespace CDATA" type="pin"><![CDATA[ ]]></field>
          <notes>notes-secret</notes><label_id>9<extra>nested-label-secret</extra>trailing-label-secret</label_id>
          <x:field name="extension-name" type="password">extension-secret</x:field>
          <?inside inside-secret?>
        </card>
        <card id="8" title="Deleted" deleted="true"><field name="PIN" type="pin">deleted-secret</field></card>
        <card id="10" title="Template" template="true"><field name="Secret" type="secret">template-secret</field></card>
        <card id="11" title="Archived" archived="true"/>
        <unknown title="unknown-secret"><field name="nested-secret">nested-value</field></unknown>
        </database><!--after-secret-->"#;
    let encrypted = encrypt(xml, PASSWORD, 2).unwrap();
    fs::write(&path, &encrypted).unwrap();
    let mut vault = Vault::open(&path, PASSWORD).unwrap();
    vault
        .upsert(Some("7"), "Pending title", &[field("pending-secret")], "")
        .unwrap();

    vault.export_redacted(&destination).unwrap();
    let output = fs::read(&destination).unwrap();
    let (document, root_index) = parse_document(&output).unwrap();
    let root = document[root_index].as_element().unwrap();
    let card = children(root, "card").next().unwrap();
    assert_eq!(attr(card, "title"), "Saved title");
    assert_eq!(attr(card, "id"), "7");
    assert_eq!(attr(card, "star"), "true");
    let archived = children(root, "card")
        .find(|card| attr(card, "id") == "11")
        .unwrap();
    assert_eq!(attr(archived, "archived"), "true");
    assert_eq!(text(children(card, "label_id").next().unwrap()), "9");
    let fields: Vec<_> = children(card, "field").collect();
    assert_eq!(attr(fields[0], "name"), "Password");
    assert_eq!(attr(fields[1], "type"), "PIN");
    assert_eq!(text(fields[0]), "[REDACTED]");
    assert_eq!(text(fields[4]), "[REDACTED]");
    assert_eq!(text(fields[5]), "[REDACTED]");
    let output = String::from_utf8(output).unwrap();
    for secret in [
        "private-pi",
        "private-comment",
        "root-secret",
        "card-secret",
        "attribute-secret",
        "password-secret",
        "history-secret",
        "old-secret",
        "tail-secret",
        "pin-secret",
        "secret-value",
        "login-secret",
        "notes-secret",
        "nested-label-secret",
        "trailing-label-secret",
        "extension-name",
        "extension-secret",
        "inside-secret",
        "deleted-secret",
        "template-secret",
        "unknown-secret",
        "nested-secret",
        "nested-value",
        "after-secret",
        "pending-secret",
        "Pending title",
    ] {
        assert!(!output.contains(secret), "export contains {secret}");
    }
    assert!(output.contains("<history"));
    assert!(output.contains("<x:field"));
    assert_eq!(fs::read(&path).unwrap(), encrypted);
    assert_eq!(vault.cards()[0].title, "Pending title");
    assert!(vault.dirty);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&destination).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}

#[cfg(debug_assertions)]
#[test]
fn debug_export_formats_fields_and_masks_history_while_preserving_selected_attributes() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("vault.db");
    let destination = directory.path().join("diagnostic.xml");
    let xml = br#"<database xmlns:x="urn:test"><history>root-history</history><card id="7" color="blue"><field name="Password" type="password" id="1" autofill="true" color="red" x:id="2" x:autofill="true" x:color="blue" history="attribute-history" custom="keep-structure">secret<history value="previous"><![CDATA[old]]><field type="password">historical-secret</field>history-tail</history></field><x:field id="3" autofill="true" color="red">extension</x:field><field name="Nested"><part>nested-secret</part></field><label_id>9<part>other-secret</part>tail-secret</label_id><group><field id="4" autofill="true" color="red">group-secret</field></group><x:history>extension-history</x:history></card></database>"#;
    let encrypted = encrypt(xml, PASSWORD, 2).unwrap();
    fs::write(&path, &encrypted).unwrap();
    let vault = Vault::open(&path, PASSWORD).unwrap();
    vault.export_redacted(&destination).unwrap();

    let output = fs::read_to_string(&destination).unwrap();
    assert!(output.lines().any(|line| line.starts_with("  <card ")));
    assert!(output.lines().any(|line| line.starts_with("    <field ")));
    assert!(output.contains("<history"));
    assert!(output.contains("<x:history"));
    for history in [
        "root-history",
        "extension-history",
        "historical-secret",
        "history-tail",
    ] {
        assert!(!output.contains(history));
    }
    for secret in [
        "nested-secret",
        "group-secret",
        "other-secret",
        "tail-secret",
    ] {
        assert!(!output.contains(secret));
    }

    let (document, root_index) = parse_document(output.as_bytes()).unwrap();
    let root = document[root_index].as_element().unwrap();
    let card = children(root, "card").next().unwrap();
    assert_eq!(attr(card, "id"), "7");
    assert_eq!(attr(card, "color"), "blue");
    let fields: Vec<_> = card
        .children
        .iter()
        .filter_map(XMLNode::as_element)
        .filter(|element| element.name == "field")
        .collect();
    assert_eq!(fields.len(), 3);
    for (field, id) in fields.iter().take(2).zip(["1", "3"]) {
        assert_eq!(attr(field, "id"), id);
        assert_eq!(attr(field, "autofill"), "true");
        assert_eq!(attr(field, "color"), "red");
    }
    assert_eq!(attr(fields[0], "x:id"), "2");
    assert_eq!(attr(fields[0], "x:autofill"), "true");
    assert_eq!(attr(fields[0], "x:color"), "blue");
    assert_eq!(attr(fields[0], "history"), "[REDACTED]");
    assert_eq!(attr(fields[0], "name"), "Password");
    assert_eq!(attr(fields[0], "type"), "password");
    assert_eq!(attr(fields[0], "custom"), "[REDACTED]");
    assert_eq!(text(fields[0]), "[REDACTED]");
    let history = children(fields[0], "history").next().unwrap();
    assert_eq!(attr(history, "value"), "[REDACTED]");
    assert_eq!(text(history), "[REDACTED]");
    assert_eq!(
        text(children(history, "field").next().unwrap()),
        "[REDACTED]"
    );
    assert_eq!(text(fields[2]), "");
    assert_eq!(text(children(card, "label_id").next().unwrap()), "9");
    let group = children(card, "group").next().unwrap();
    let nested = children(group, "field").next().unwrap();
    assert_eq!(attr(nested, "id"), "4");
    assert_eq!(attr(nested, "autofill"), "true");
    assert_eq!(attr(nested, "color"), "red");
    assert_eq!(fs::read(path).unwrap(), encrypted);
}

#[cfg(debug_assertions)]
#[test]
fn debug_export_masks_every_value_inside_history() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("vault.db");
    let destination = directory.path().join("diagnostic.xml");
    let xml = br#"<database xmlns:x="urn:test"><card id="7"><field name="Secret" type="password"><history id="history-id" autofill="history-autofill" color="history-color"><field name="old-name" type="password" id="old-id"><![CDATA[old-password]]><!--old-comment--><?old old-pi?></field><label_id>old-label</label_id></history></field><x:history x:history="old-attribute"><x:field id="old-extension-id">old-extension-value</x:field></x:history></card></database>"#;
    let encrypted = encrypt(xml, PASSWORD, 2).unwrap();
    fs::write(&path, &encrypted).unwrap();
    Vault::open(&path, PASSWORD)
        .unwrap()
        .export_redacted(&destination)
        .unwrap();
    let output = fs::read_to_string(destination).unwrap();
    for secret in [
        "history-id",
        "history-autofill",
        "history-color",
        "old-name",
        "old-id",
        "old-password",
        "old-comment",
        "old-pi",
        "old-label",
        "old-attribute",
        "old-extension-id",
        "old-extension-value",
    ] {
        assert!(!output.contains(secret), "export contains {secret}");
    }
    assert!(output.contains("<history"));
    assert!(output.contains("<x:history"));
    let (document, root_index) = parse_document(output.as_bytes()).unwrap();
    assert_eq!(
        attr(
            children(document[root_index].as_element().unwrap(), "card")
                .next()
                .unwrap(),
            "id"
        ),
        "7"
    );
    assert_eq!(fs::read(path).unwrap(), encrypted);
}

#[cfg(debug_assertions)]
#[test]
fn debug_export_replaces_an_existing_file_with_private_redacted_output() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("vault.db");
    let destination = directory.path().join("existing.xml");
    let encrypted = encrypt(XML, PASSWORD, 2).unwrap();
    fs::write(&path, &encrypted).unwrap();
    fs::write(&destination, b"old export").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&destination, fs::Permissions::from_mode(0o644)).unwrap();
    }

    Vault::open(&path, PASSWORD)
        .unwrap()
        .export_redacted(&destination)
        .unwrap();

    let output = fs::read(&destination).unwrap();
    let (document, root_index) = parse_document(&output).unwrap();
    let card = children(document[root_index].as_element().unwrap(), "card")
        .next()
        .unwrap();
    assert_eq!(text(children(card, "field").next().unwrap()), "[REDACTED]");
    assert!(!String::from_utf8_lossy(&output).contains("old export"));
    assert_eq!(fs::read(&path).unwrap(), encrypted);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(destination).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}

#[cfg(debug_assertions)]
#[test]
fn debug_export_protects_the_database_and_does_not_fall_back_to_memory() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("vault.db");
    let destination = directory.path().join("existing.xml");
    let encrypted = encrypt(XML, PASSWORD, 2).unwrap();
    fs::write(&path, &encrypted).unwrap();
    fs::write(&destination, b"existing").unwrap();
    let vault = Vault::open(&path, PASSWORD).unwrap();

    assert!(vault.export_redacted(&path).is_err());
    assert_eq!(fs::read(&path).unwrap(), encrypted);
    assert!(vault.export_redacted(directory.path()).is_err());
    #[cfg(unix)]
    {
        let link = directory.path().join("link.xml");
        std::os::unix::fs::symlink(&destination, &link).unwrap();
        assert!(vault.export_redacted(&link).is_err());
        assert_eq!(fs::read(&destination).unwrap(), b"existing");
        let hard_link = directory.path().join("vault-hard-link.xml");
        fs::hard_link(&path, &hard_link).unwrap();
        assert!(vault.export_redacted(&hard_link).is_err());
        assert_eq!(fs::read(&path).unwrap(), encrypted);
        assert_eq!(fs::read(&hard_link).unwrap(), encrypted);
        let source_link = directory.path().join("vault-link.db");
        std::os::unix::fs::symlink(&path, &source_link).unwrap();
        assert!(Vault::open(&source_link, PASSWORD)
            .unwrap()
            .export_redacted(&path)
            .is_err());
        assert_eq!(fs::read(&path).unwrap(), encrypted);
    }
    let replaced_destination = directory.path().join("replaced.xml");
    fs::write(&path, encrypt(XML, "different password", 2).unwrap()).unwrap();
    assert!(vault.export_redacted(&replaced_destination).is_err());
    assert!(!replaced_destination.exists());
    assert!(vault.export_redacted(&destination).is_err());
    assert_eq!(fs::read(&destination).unwrap(), b"existing");
    fs::remove_file(&path).unwrap();
    let missing_destination = directory.path().join("missing.xml");
    assert!(vault.export_redacted(&missing_destination).is_err());
    assert!(!missing_destination.exists());
    assert!(!fs::read_dir(directory.path()).unwrap().any(|entry| entry
        .unwrap()
        .file_name()
        .to_string_lossy()
        .starts_with(".safeincloud-export-")));
}

#[cfg(debug_assertions)]
#[test]
fn debug_export_preserves_public_fixture_structure() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("vault.db");
    let destination = directory.path().join("diagnostic.xml");
    fs::write(&path, fixture()).unwrap();
    let vault = Vault::open(&path, "foobar").unwrap();
    vault.export_redacted(&destination).unwrap();
    let (document, root_index) = parse_document(&fs::read(destination).unwrap()).unwrap();
    let root = document[root_index].as_element().unwrap();
    assert!(children(root, "card").any(|card| attr(card, "id") == "101"));
    assert!(children(root, "label").any(|label| attr(label, "name") == "Geschäftlich"));
    assert!(children(root, "card")
        .flat_map(|card| children(card, "field"))
        .all(|field| text(field).trim().is_empty() || text(field) == "[REDACTED]"));
}

#[test]
fn saves_are_atomic_encrypted_and_backed_up() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("demo.db");
    let original = encrypt(XML, PASSWORD, 2).unwrap();
    fs::write(&path, &original).unwrap();
    let mut vault = Vault::open(&path, PASSWORD).unwrap();
    vault
        .upsert(None, "Another", &[field("new-secret")], "")
        .unwrap();
    vault.save().unwrap();
    assert!(!vault.dirty);
    assert_eq!(
        fs::read(vault.last_backup.as_ref().unwrap()).unwrap(),
        original
    );
    assert_eq!(vault.snapshot_digest(), digest(&fs::read(&path).unwrap()));
    assert_eq!(Vault::open(&path, PASSWORD).unwrap().cards().len(), 2);
    assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 2);
    vault.save().unwrap(); // A clean save must not generate another backup.
    assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 2);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}

#[test]
fn conflicting_edits_are_not_overwritten() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("demo.db");
    fs::write(&path, encrypt(XML, PASSWORD, 2).unwrap()).unwrap();
    let mut vault = Vault::open(&path, PASSWORD).unwrap();
    vault.delete("7").unwrap();
    fs::write(&path, b"external change").unwrap();
    assert!(vault
        .save()
        .unwrap_err()
        .to_string()
        .contains("changed outside"));
    assert_eq!(fs::read(&path).unwrap(), b"external change");
    assert!(vault.dirty);
    assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 1);
}

#[test]
fn trash_is_recoverable_and_favorite_retains_fields() {
    let encrypted = encrypt(XML, PASSWORD, 2).unwrap();
    let mut vault = Vault::from_encrypted("unused", &encrypted, PASSWORD).unwrap();
    vault.set_favorite("7", false).unwrap();
    assert!(!vault.cards()[0].favorite);
    assert_eq!(vault.cards()[0].fields[0].value, "fake");
    vault.delete("7").unwrap();
    assert!(vault.cards().is_empty());
    let card = vault.root().get_child("card").unwrap();
    assert!(flag(card, "deleted"));
    assert!(card.get_child("field").is_some());
}

#[test]
fn archive_trash_restore_and_unarchive_keep_the_flags_independent() {
    let xml = br#"<database>
        <card id="7" title="Normal"/>
        <card id="8" title="Archived" archived="true"/>
        <card id="9" title="Archived in trash" archived="true" deleted="true"/>
        <card id="10" title="Template in trash" template="true" deleted="true"/>
        <card id="11" title="Trash"/>
    </database>"#;
    let mut vault =
        Vault::from_encrypted("unused", &encrypt(xml, PASSWORD, 2).unwrap(), PASSWORD).unwrap();
    let ids = |cards: Vec<Card>| cards.into_iter().map(|card| card.id).collect::<Vec<_>>();

    assert_eq!(ids(vault.cards()), ["7", "11"]);
    assert_eq!(ids(vault.archived_cards()), ["8"]);
    assert_eq!(ids(vault.trashed_cards()), ["9", "10"]);

    vault.restore("9").unwrap();
    assert_eq!(ids(vault.archived_cards()), ["8", "9"]);
    vault.delete("8").unwrap();
    assert!(flag(
        children(vault.root(), "card")
            .find(|card| attr(card, "id") == "8")
            .unwrap(),
        "archived"
    ));
    vault.restore("8").unwrap();
    vault.unarchive("8").unwrap();
    assert_eq!(ids(vault.cards()), ["7", "8", "11"]);

    vault.delete("11").unwrap();
    vault.archive("11").unwrap();
    assert_eq!(ids(vault.archived_cards()), ["9", "11"]);
    assert!(!flag(
        children(vault.root(), "card")
            .find(|card| attr(card, "id") == "11")
            .unwrap(),
        "deleted"
    ));

    let reopened = Vault::from_encrypted("unused", &vault.encrypted().unwrap(), PASSWORD).unwrap();
    assert_eq!(ids(reopened.archived_cards()), ["9", "11"]);
    assert_eq!(ids(reopened.trashed_cards()), ["10"]);
}

#[test]
fn permanent_delete_and_empty_trash_replace_content_with_ghost_ids() {
    let xml = br#"<database><card id="1" title="First" deleted="true"><field name="Secret">first-secret</field></card><card id="2" title="Second" archived="true" deleted="true"><field name="Secret">second-secret</field></card><card id="3" title="Keep"/></database>"#;
    let mut vault =
        Vault::from_encrypted("unused", &encrypt(xml, PASSWORD, 2).unwrap(), PASSWORD).unwrap();

    vault.delete("1").unwrap();
    assert!(children(vault.root(), "card").all(|card| attr(card, "id") != "1"));
    let ghost = children(vault.root(), "ghost")
        .find(|ghost| attr(ghost, "id") == "1")
        .unwrap();
    let time_stamp = attr(ghost, "time_stamp").parse::<u128>().unwrap();
    assert!(time_stamp > 0);
    assert_eq!(attr(ghost, "first_stamp"), time_stamp.to_string());
    let deleted =
        String::from_utf8(decrypt(&vault.encrypted().unwrap(), PASSWORD).unwrap()).unwrap();
    assert!(!deleted.contains("first-secret"));

    assert_eq!(vault.empty_trash().unwrap(), 1);
    assert!(children(vault.root(), "card").all(|card| attr(card, "id") != "2"));
    let ghost = children(vault.root(), "ghost")
        .find(|ghost| attr(ghost, "id") == "2")
        .unwrap();
    assert!(attr(ghost, "time_stamp").parse::<u128>().unwrap() > 0);
    assert_eq!(
        vault
            .cards()
            .iter()
            .map(|card| card.id.as_str())
            .collect::<Vec<_>>(),
        ["3"]
    );
    let saved = String::from_utf8(decrypt(&vault.encrypted().unwrap(), PASSWORD).unwrap()).unwrap();
    assert!(!saved.contains("first-secret"));
    assert!(!saved.contains("second-secret"));
}

#[test]
fn merges_independent_item_changes_and_preserves_extensions() {
    let base = br#"<database><card id="1" title="One"/><card id="2" title="Two"/><extension opaque="keep"/></database>"#;
    let local = br#"<database><card id="1" title="Local"/><card id="2" title="Two"/><extension opaque="keep"/></database>"#;
    let remote = br#"<database><card id="1" title="One"/><card id="2" title="Remote"/><extension opaque="keep"/></database>"#;
    let base = encrypt(base, PASSWORD, 2).unwrap();
    let remote = encrypt(remote, PASSWORD, 2).unwrap();
    let vault =
        Vault::from_encrypted("unused", &encrypt(local, PASSWORD, 2).unwrap(), PASSWORD).unwrap();
    let MergeOutcome::Merged(merged) = vault
        .merge_versions(&base, &remote, &Default::default())
        .unwrap()
    else {
        panic!("independent changes should merge");
    };
    assert_eq!(
        merged
            .cards()
            .iter()
            .map(|card| card.title.as_str())
            .collect::<Vec<_>>(),
        ["Local", "Remote"]
    );
    assert!(children(merged.root(), "extension").any(|node| attr(node, "opaque") == "keep"));
    assert!(merged.dirty);
}

#[test]
fn additions_deletions_and_label_changes_require_explicit_choices() {
    let base = encrypt(
        br#"<database><card id="1" title="Original"/><label id="2" name="Old"/></database>"#,
        PASSWORD,
        2,
    )
    .unwrap();
    let remote = encrypt(
        br#"<database><ghost id="1"/><label id="2" name="New"/><card id="3" title="New"/></database>"#,
        PASSWORD,
        2,
    )
    .unwrap();
    let vault = Vault::from_encrypted("unused", &base, PASSWORD).unwrap();
    let MergeOutcome::Conflicts(conflicts) = vault
        .merge_versions(&base, &remote, &Default::default())
        .unwrap()
    else {
        panic!("unverified item changes must require a selection");
    };
    assert_eq!(
        conflicts
            .iter()
            .map(|item| item.id.as_str())
            .collect::<Vec<_>>(),
        ["1", "2", "3"]
    );
    let choices = [
        ("1".to_string(), MergeChoice::Remote),
        ("2".to_string(), MergeChoice::Remote),
        ("3".to_string(), MergeChoice::Remote),
    ]
    .into_iter()
    .collect();
    let MergeOutcome::Merged(merged) = vault.merge_versions(&base, &remote, &choices).unwrap()
    else {
        panic!("explicit selections must resolve the conflicts");
    };
    assert_eq!(children(merged.root(), "ghost").count(), 1);
    assert_eq!(
        attr(children(merged.root(), "label").next().unwrap(), "name"),
        "New"
    );
    assert_eq!(merged.cards()[0].title, "New");
}

#[test]
fn conflicting_card_and_ghost_require_an_explicit_choice() {
    let base = encrypt(
        br#"<database><card id="1" title="Original"/></database>"#,
        PASSWORD,
        2,
    )
    .unwrap();
    let local = encrypt(
        br#"<database><card id="1" title="Edited"/></database>"#,
        PASSWORD,
        2,
    )
    .unwrap();
    let remote = encrypt(
        br#"<database><ghost id="1" time_stamp="10"/></database>"#,
        PASSWORD,
        2,
    )
    .unwrap();
    let vault = Vault::from_encrypted("unused", &local, PASSWORD).unwrap();
    let MergeOutcome::Conflicts(conflicts) = vault
        .merge_versions(&base, &remote, &Default::default())
        .unwrap()
    else {
        panic!("card/ghost conflict must not be resolved automatically");
    };
    assert_eq!(conflicts.len(), 1);
    assert_eq!(conflicts[0].id, "1");
    assert_eq!(conflicts[0].local.as_ref().unwrap().title, "Edited");
    assert_eq!(conflicts[0].remote.as_ref().unwrap().kind, "ghost");
    for (choice, expected_cards) in [(MergeChoice::Local, 1), (MergeChoice::Remote, 0)] {
        let choices = [("1".to_string(), choice)].into_iter().collect();
        let MergeOutcome::Merged(merged) = vault.merge_versions(&base, &remote, &choices).unwrap()
        else {
            panic!("explicit selection must resolve the conflict");
        };
        assert_eq!(merged.cards().len(), expected_cards);
        assert_eq!(children(merged.root(), "ghost").count(), 1 - expected_cards);
    }
}

#[test]
fn merge_rejects_duplicate_ids_and_changed_unknown_root_content() {
    let base = encrypt(
        br#"<database><card id="1"/><extra>base</extra></database>"#,
        PASSWORD,
        2,
    )
    .unwrap();
    let local = Vault::from_encrypted("unused", &base, PASSWORD).unwrap();
    for remote in [
        br#"<database><card id="1"/><extra>changed</extra></database>"#.as_slice(),
        br#"<database><card id="1"/><ghost id="1"/><extra>base</extra></database>"#.as_slice(),
    ] {
        let remote = encrypt(remote, PASSWORD, 2).unwrap();
        assert!(local
            .merge_versions(&base, &remote, &Default::default())
            .is_err());
    }
    let opaque = encrypt(
        br#"<database><card id="1"/><extra id="2">base</extra></database>"#,
        PASSWORD,
        2,
    )
    .unwrap();
    let local = Vault::from_encrypted("unused", &opaque, PASSWORD).unwrap();
    let remote = encrypt(
        br#"<database><card id="1"/><card id="2"/><extra id="2">base</extra></database>"#,
        PASSWORD,
        2,
    )
    .unwrap();
    assert!(local
        .merge_versions(&opaque, &remote, &Default::default())
        .is_err());
}

#[test]
fn replacement_refuses_pending_edits_and_recovery_preserves_baseline() {
    let original = encrypt(XML, PASSWORD, 2).unwrap();
    let fresh = encrypt(
        b"<database><card id=\"4\" title=\"Cloud\"/></database>",
        PASSWORD,
        1,
    )
    .unwrap();
    let mut vault = Vault::from_encrypted("same.db", &original, PASSWORD).unwrap();
    vault.validate_encrypted(&fresh).unwrap();
    assert_eq!(vault.cards()[0].title, "Old");
    vault.replace_from_encrypted(&fresh).unwrap();
    assert_eq!(vault.path, PathBuf::from("same.db"));
    assert_eq!(vault.cards()[0].title, "Cloud");
    assert_eq!(vault.snapshot_digest(), digest(&fresh));
    assert!(!vault.dirty);
    vault.delete("4").unwrap();
    assert!(vault.replace_from_encrypted(&original).is_err());
    let recovery = vault.encrypted().unwrap();
    let mut recovered = Vault::from_encrypted("same.db", &recovery, PASSWORD).unwrap();
    recovered.restore_pending_baseline(digest(&fresh));
    assert!(recovered.dirty);
    assert_eq!(recovered.snapshot_digest(), digest(&fresh));
}

#[test]
fn rejects_truncation_versions_dtds_and_deep_xml() {
    for length in (0..150).chain(std::iter::once(fixture().len() - 1)) {
        assert!(
            decrypt(&fixture()[..length], "foobar").is_err(),
            "Accepted prefix {length}"
        );
    }
    let mut unknown = fixture().to_vec();
    unknown[2] = 99;
    assert!(decrypt(&unknown, "foobar").is_err());
    for xml in [
        b"<wrong/>".as_slice(),
        b"<!DOCTYPE database [<!ENTITY x 'bad'>]><database>&x;</database>",
    ] {
        assert!(decrypt(&encrypt(xml, "test", 2).unwrap(), "test").is_err());
    }
    let deep = format!(
        "<database>{}{}</database>",
        "<nested>".repeat(129),
        "</nested>".repeat(129)
    );
    assert!(decrypt(&encrypt(deep.as_bytes(), "test", 2).unwrap(), "test").is_err());
}

#[test]
fn decompression_is_bounded() {
    let oversized = vec![b' '; MAX_XML + 1];
    assert!(encrypt(&oversized, "test", 2).is_err());
    // Construct a syntactically valid envelope whose expansion crosses the limit.
    let mut compressor = ZlibEncoder::new(Vec::new(), Compression::fast());
    compressor.write_all(&oversized).unwrap();
    let compressed = compressor.finish().unwrap();
    let salt = [b's'; 16];
    let iv = [b'i'; 16];
    let key = [b'k'; 32];
    let payload_iv = [b'j'; 16];
    let mut outer = [0; 32];
    pbkdf2_hmac::<Sha1>(b"test", &salt, 10_000, &mut outer);
    let mut check = [0; 32];
    pbkdf2_hmac::<Sha1>(&key, &salt, 1_000, &mut check);
    let mut descriptor = Vec::new();
    pack(&mut descriptor, &payload_iv).unwrap();
    pack(&mut descriptor, &key).unwrap();
    pack(&mut descriptor, &check).unwrap();
    let mut envelope = vec![5, 5, 2];
    for value in [
        &salt[..],
        &iv[..],
        &salt[..],
        &encrypt_cbc(&outer, &iv, &descriptor).unwrap()[..],
    ] {
        pack(&mut envelope, value).unwrap();
    }
    envelope.extend(encrypt_cbc(&key, &payload_iv, &compressed).unwrap());
    assert!(decrypt(&envelope, "test")
        .unwrap_err()
        .to_string()
        .contains("64 MiB"));
}

#[test]
fn descriptor_verification_and_zlib_end_marker_are_required() {
    let salt = [b's'; 16];
    let iv = [b'i'; 16];
    let key = [b'k'; 32];
    let payload_iv = [b'j'; 16];
    let mut outer = [0; 32];
    pbkdf2_hmac::<Sha1>(b"test", &salt, 10_000, &mut outer);
    let mut good_check = [0; 32];
    pbkdf2_hmac::<Sha1>(&key, &salt, 1_000, &mut good_check);
    let mut compressor = ZlibEncoder::new(Vec::new(), Compression::default());
    compressor.write_all(b"<database/>").unwrap();
    let compressed = compressor.finish().unwrap();
    for (check, body) in [
        ([0; 32], &compressed[..]),
        (good_check, &compressed[..compressed.len() - 2]),
    ] {
        let mut descriptor = Vec::new();
        pack(&mut descriptor, &payload_iv).unwrap();
        pack(&mut descriptor, &key).unwrap();
        pack(&mut descriptor, &check).unwrap();
        let mut envelope = vec![5, 5, 2];
        for value in [
            &salt[..],
            &iv[..],
            &salt[..],
            &encrypt_cbc(&outer, &iv, &descriptor).unwrap()[..],
        ] {
            pack(&mut envelope, value).unwrap();
        }
        envelope.extend(encrypt_cbc(&key, &payload_iv, body).unwrap());
        assert!(decrypt(&envelope, "test").is_err());
    }
}
