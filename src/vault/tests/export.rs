use super::*;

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
          <file name="attachment-secret-name">attachment-secret-content</file>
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
        "attachment-secret-name",
        "attachment-secret-content",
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
