use super::*;
use zeroize::Zeroizing;

#[test]
fn attachments_are_edited_transactionally_and_preserve_opaque_content() {
    let xml = br#"<database><card id="7" title="Test"><file name="same">eJwrSS0uAQAEXQHB</file><unknown keep="yes"/><file name="remote" external="42"/><file name="same">eJwDAAAAAAE=</file></card></database>"#;
    let mut vault =
        Vault::from_encrypted("unused", &encrypt(xml, PASSWORD, 2).unwrap(), PASSWORD).unwrap();
    let card = vault.cards().remove(0);
    assert_eq!(card.attachments.len(), 3);
    assert!(!card.attachments[1].supported);
    assert_eq!(&*vault.attachment_data("7", 0).unwrap(), b"test");
    assert!(vault.attachment_data("7", 1).is_err());
    assert!(vault.attachment_data("7", 2).unwrap().is_empty());
    let revision = vault.card_revision("7").unwrap();

    let invalid = [AttachmentEdit::Remove { index: 1 }];
    assert!(vault
        .upsert_with_attachments(Some("7"), "Changed", &[], "", &invalid)
        .is_err());
    assert_eq!(vault.cards()[0].title, "Test");
    assert!(!vault.dirty);
    assert_eq!(vault.card_revision("7").unwrap(), revision);

    let edits = [
        AttachmentEdit::Replace {
            index: 0,
            name: "été.txt".into(),
            data: Zeroizing::new(b"replacement".to_vec()),
        },
        AttachmentEdit::Remove { index: 2 },
        AttachmentEdit::Add {
            name: "empty".into(),
            data: Zeroizing::new(Vec::new()),
        },
    ];
    vault
        .upsert_with_attachments(Some("7"), "Changed", &[], "", &edits)
        .unwrap();
    assert_ne!(vault.card_revision("7").unwrap(), revision);
    let saved = vault.encrypted().unwrap();
    let reopened = Vault::from_encrypted("unused", &saved, PASSWORD).unwrap();
    let card = reopened.cards().remove(0);
    assert_eq!(
        card.attachments
            .iter()
            .map(|file| file.name.as_str())
            .collect::<Vec<_>>(),
        ["été.txt", "remote", "empty"]
    );
    assert_eq!(&*reopened.attachment_data("7", 0).unwrap(), b"replacement");
    assert!(reopened.attachment_data("7", 2).unwrap().is_empty());
    let root = children(reopened.root(), "card").next().unwrap();
    assert_eq!(
        attr(children(root, "file").nth(1).unwrap(), "external"),
        "42"
    );
    assert!(root.get_child("unknown").is_some());
}

#[test]
fn attachment_decoding_accepts_wrapped_base64_and_rejects_bad_data() {
    let xml = br#"<database><card id="7"><file name="good">eJwr
SS0uAQAEXQHB</file><file name="bad">not base64!</file><file name="truncated">eJwr</file></card></database>"#;
    let vault =
        Vault::from_encrypted("unused", &encrypt(xml, PASSWORD, 2).unwrap(), PASSWORD).unwrap();
    assert_eq!(&*vault.attachment_data("7", 0).unwrap(), b"test");
    assert!(vault.attachment_data("7", 1).is_err());
    assert!(vault.attachment_data("7", 2).is_err());
    let mut vault = vault;
    assert!(vault
        .upsert_with_attachments(
            Some("7"),
            "Changed",
            &[],
            "",
            &[AttachmentEdit::Remove { index: 1 }]
        )
        .is_err());
    assert_eq!(vault.cards()[0].attachments.len(), 3);
}

#[test]
fn attachment_export_is_private_and_never_replaces_existing_files() {
    let xml =
        br#"<database><card id="7"><file name="test">eJwrSS0uAQAEXQHB</file></card></database>"#;
    let vault =
        Vault::from_encrypted("unused", &encrypt(xml, PASSWORD, 2).unwrap(), PASSWORD).unwrap();
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("export");
    vault.export_attachment("7", 0, &path).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), b"test");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    assert!(vault.export_attachment("7", 0, &path).is_err());
    assert_eq!(std::fs::read(&path).unwrap(), b"test");
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let link = directory.path().join("link");
        symlink(&path, &link).unwrap();
        assert!(vault.export_attachment("7", 0, &link).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"test");
    }
}

#[test]
fn attachments_reject_duplicate_card_ids_and_oversized_input() {
    let xml = br#"<database><card id="7"/><card id="7"/></database>"#;
    let mut vault =
        Vault::from_encrypted("unused", &encrypt(xml, PASSWORD, 2).unwrap(), PASSWORD).unwrap();
    assert!(vault.attachment_data("7", 0).is_err());
    assert!(vault
        .upsert_with_attachments(Some("7"), "Changed", &[], "", &[])
        .is_err());
    assert!(!vault.dirty);
    let xml = br#"<database><card id="7"/></database>"#;
    let mut vault =
        Vault::from_encrypted("unused", &encrypt(xml, PASSWORD, 2).unwrap(), PASSWORD).unwrap();
    let edits = [AttachmentEdit::Add {
        name: "large".into(),
        data: Zeroizing::new(vec![0; MAX_ATTACHMENT + 1]),
    }];
    assert!(vault
        .upsert_with_attachments(Some("7"), "Changed", &[], "", &edits)
        .is_err());
    assert!(!vault.dirty);
    assert!(vault.cards()[0].attachments.is_empty());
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
