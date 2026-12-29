use super::*;

#[test]
fn conflicting_attachments_are_visible_and_selected_with_the_entire_card() {
    let base = encrypt(br#"<database><card id="1" title="Base"><file name="base">eJwrSS0uAQAEXQHB</file></card></database>"#, PASSWORD, 2).unwrap();
    let local = encrypt(br#"<database><card id="1" title="Local"><file name="local">eJwrSS0uAQAEXQHB</file></card></database>"#, PASSWORD, 2).unwrap();
    let remote = encrypt(br#"<database><card id="1" title="Remote"><file name="remote">eJwDAAAAAAE=</file></card></database>"#, PASSWORD, 2).unwrap();
    let vault = Vault::from_encrypted("unused", &local, PASSWORD).unwrap();
    let MergeOutcome::Conflicts(conflicts) = vault
        .merge_versions(&base, &remote, &Default::default())
        .unwrap()
    else {
        panic!("same-card attachment changes must conflict");
    };
    assert_eq!(
        conflicts[0].local.as_ref().unwrap().attachments[0].name,
        "local"
    );
    assert_eq!(
        conflicts[0].remote.as_ref().unwrap().attachments[0].name,
        "remote"
    );
    let choices = [("1".to_string(), MergeChoice::Remote)]
        .into_iter()
        .collect();
    let MergeOutcome::Merged(merged) = vault.merge_versions(&base, &remote, &choices).unwrap()
    else {
        panic!("explicit selection must resolve the conflict");
    };
    assert_eq!(merged.cards()[0].title, "Remote");
    assert_eq!(merged.cards()[0].attachments[0].name, "remote");
    assert!(merged.attachment_data("1", 0).unwrap().is_empty());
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
