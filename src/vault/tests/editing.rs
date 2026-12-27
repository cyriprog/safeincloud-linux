use super::*;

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
