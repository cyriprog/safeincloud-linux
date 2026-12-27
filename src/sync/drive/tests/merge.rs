use super::*;

#[test]
fn network_error_during_merge_preserves_local_edits() {
    let (_dir, drive) = setup();
    let original = encrypted("Original");
    let remote = encrypted("Remote edits");
    let (drive, server) = serve(drive, vec![(200, metadata("\"remote-edits\"", &remote))]);
    let mut session = session(&drive, &original);
    let mut vault = Vault::open(&session.path, "synthetic-password").unwrap();
    vault.set_favorite("1", true).unwrap();
    assert!(session.sync(&mut vault).is_err());
    assert!(!vault.dirty);
    assert_eq!(vault.cards()[0].title, "Original");
    assert!(vault.cards()[0].favorite);
    assert_eq!(session.base_digest, digest(&original));
    assert_ne!(read_private(&session.path, MAX_FILE).unwrap(), remote);
    assert_eq!(server.join().unwrap().len(), 1);
}

#[test]
fn independent_changes_merge_and_upload_against_downloaded_etag() {
    let (_dir, drive) = setup();
    let original = encrypt(
        br#"<database><card id="1" title="Local"/><card id="2" title="Original"/></database>"#,
        "synthetic-password",
        2,
    )
    .unwrap();
    let remote = encrypt(
        br#"<database><card id="1" title="Local"/><card id="2" title="Remote"/></database>"#,
        "synthetic-password",
        2,
    )
    .unwrap();
    let (drive, server) = serve(
        drive,
        vec![
            (200, metadata("\"remote\"", &remote)),
            (200, metadata("\"remote\"", &remote)),
            (200, remote.clone()),
            (200, metadata("\"remote\"", &remote)),
            (200, b"{}".to_vec()),
            (0, Vec::new()),
        ],
    );
    let mut session = session(&drive, &original);
    let mut vault = Vault::open(&session.path, "synthetic-password").unwrap();
    vault.set_favorite("1", true).unwrap();
    assert!(matches!(
        session.sync(&mut vault).unwrap(),
        SyncResult::Completed(_)
    ));
    let cards = vault.cards();
    assert!(cards[0].favorite);
    assert_eq!(cards[1].title, "Remote");
    let saved = read_private(&session.path, MAX_FILE).unwrap();
    assert_eq!(session.base_digest, digest(&saved));
    assert_eq!(session.etag.as_deref(), Some("\"merged\""));
    assert!(fs::read_dir(drive.data_directory())
        .unwrap()
        .filter_map(Result::ok)
        .filter(|entry| entry
            .file_name()
            .to_string_lossy()
            .starts_with("merge-remote-"))
        .any(|entry| read_private(&entry.path(), MAX_FILE).unwrap() == remote));
    let requests = server.join().unwrap();
    assert_eq!(requests.len(), 6);
    assert!(String::from_utf8_lossy(&requests[4])
        .to_ascii_lowercase()
        .contains("if-match: \"remote\""));
}

#[test]
fn stale_manual_resolution_does_not_change_the_local_copy() {
    let (_dir, drive) = setup();
    let original = encrypted("Original");
    let remote = encrypted("Remote");
    let (drive, server) = serve(
        drive,
        vec![
            (200, metadata("\"remote\"", &remote)),
            (200, metadata("\"remote\"", &remote)),
            (200, remote.clone()),
            (200, metadata("\"remote\"", &remote)),
        ],
    );
    let mut session = session(&drive, &original);
    let mut vault = Vault::open(&session.path, "synthetic-password").unwrap();
    vault.upsert(Some("1"), "Local", &[], "").unwrap();
    let SyncResult::Conflicts(pending) = session.sync(&mut vault).unwrap() else {
        panic!("simultaneous changes must require a selection");
    };
    let local = read_private(&session.path, MAX_FILE).unwrap();
    server.join().unwrap();
    let (drive, server) = serve(drive, vec![(200, metadata("\"newer\"", &remote))]);
    session.drive = drive;
    let choices = [("1".to_string(), MergeChoice::Remote)]
        .into_iter()
        .collect();
    assert!(session
        .resolve_merge(&mut vault, pending, &choices)
        .is_err());
    assert_eq!(read_private(&session.path, MAX_FILE).unwrap(), local);
    assert_eq!(vault.cards()[0].title, "Local");
    assert_eq!(session.base_digest, digest(&original));
    assert_eq!(server.join().unwrap().len(), 1);
}

#[test]
fn incomplete_manual_resolution_does_not_write_or_upload() {
    let (_dir, drive) = setup();
    let original = encrypted("Original");
    let remote = encrypted("Remote");
    let (drive, server) = serve(
        drive,
        vec![
            (200, metadata("\"remote\"", &remote)),
            (200, metadata("\"remote\"", &remote)),
            (200, remote.clone()),
            (200, metadata("\"remote\"", &remote)),
        ],
    );
    let mut session = session(&drive, &original);
    let mut vault = Vault::open(&session.path, "synthetic-password").unwrap();
    vault.upsert(Some("1"), "Local", &[], "").unwrap();
    let SyncResult::Conflicts(pending) = session.sync(&mut vault).unwrap() else {
        panic!("simultaneous changes must require a selection");
    };
    let local = read_private(&session.path, MAX_FILE).unwrap();
    server.join().unwrap();
    let (drive, server) = serve(drive, vec![(200, metadata("\"remote\"", &remote))]);
    session.drive = drive;
    assert!(session
        .resolve_merge(&mut vault, pending, &HashMap::new())
        .is_err());
    assert_eq!(read_private(&session.path, MAX_FILE).unwrap(), local);
    assert_eq!(vault.cards()[0].title, "Local");
    assert_eq!(session.base_digest, digest(&original));
    assert_eq!(server.join().unwrap().len(), 1);
}

#[test]
fn local_change_invalidates_manual_resolution_before_network_access() {
    let (_dir, drive) = setup();
    let original = encrypted("Original");
    let remote = encrypted("Remote");
    let (drive, server) = serve(
        drive,
        vec![
            (200, metadata("\"remote\"", &remote)),
            (200, metadata("\"remote\"", &remote)),
            (200, remote.clone()),
            (200, metadata("\"remote\"", &remote)),
        ],
    );
    let mut session = session(&drive, &original);
    let mut vault = Vault::open(&session.path, "synthetic-password").unwrap();
    vault.upsert(Some("1"), "Local", &[], "").unwrap();
    let SyncResult::Conflicts(pending) = session.sync(&mut vault).unwrap() else {
        panic!("simultaneous changes must require a selection");
    };
    assert_eq!(server.join().unwrap().len(), 4);
    let changed = encrypted("External change");
    atomic_private(&session.path, &changed).unwrap();
    let choices = [("1".to_string(), MergeChoice::Remote)]
        .into_iter()
        .collect();
    assert!(session
        .resolve_merge(&mut vault, pending, &choices)
        .is_err());
    assert_eq!(read_private(&session.path, MAX_FILE).unwrap(), changed);
    assert_eq!(session.base_digest, digest(&original));
}

#[test]
fn failed_merge_upload_preserves_local_remote_and_old_baseline() {
    let (_dir, drive) = setup();
    let original = encrypt(
        br#"<database><card id="1" title="Local"/><card id="2" title="Original"/></database>"#,
        "synthetic-password",
        2,
    )
    .unwrap();
    let remote = encrypt(
        br#"<database><card id="1" title="Local"/><card id="2" title="Remote"/></database>"#,
        "synthetic-password",
        2,
    )
    .unwrap();
    let (drive, server) = serve(
        drive,
        vec![
            (200, metadata("\"remote\"", &remote)),
            (200, metadata("\"remote\"", &remote)),
            (200, remote.clone()),
            (200, metadata("\"remote\"", &remote)),
            (412, b"{}".to_vec()),
        ],
    );
    let mut session = session(&drive, &original);
    let mut vault = Vault::open(&session.path, "synthetic-password").unwrap();
    vault.set_favorite("1", true).unwrap();
    vault.save().unwrap();
    let local = read_private(&session.path, MAX_FILE).unwrap();
    assert!(session.sync(&mut vault).is_err());
    assert_eq!(session.base_digest, digest(&original));
    assert_eq!(session.etag.as_deref(), Some("\"base\""));
    assert!(vault.cards()[0].favorite);
    assert_eq!(vault.cards()[1].title, "Remote");
    let saved = read_private(&session.path, MAX_FILE).unwrap();
    let reopened = Vault::from_encrypted(&session.path, &saved, "synthetic-password").unwrap();
    assert_eq!(reopened.cards()[1].title, "Remote");
    let mut found_local = false;
    let mut found_remote = false;
    for entry in fs::read_dir(drive.data_directory()).unwrap() {
        let entry = entry.unwrap();
        if entry.file_name().to_string_lossy().starts_with("vault-")
            || entry
                .file_name()
                .to_string_lossy()
                .starts_with("merge-remote-")
        {
            let bytes = read_private(&entry.path(), MAX_FILE).unwrap();
            found_local |= bytes == local;
            found_remote |= bytes == remote;
        }
    }
    assert!(found_local && found_remote);
    assert_eq!(server.join().unwrap().len(), 5);
}

#[test]
fn missing_common_baseline_never_overwrites_either_side() {
    let (_dir, drive) = setup();
    let original = encrypted("Original");
    let local = encrypted("Local");
    let remote = encrypted("Remote");
    let (drive, server) = serve(drive, vec![(200, metadata("\"remote\"", &remote))]);
    let mut session = session(&drive, &original);
    atomic_private(&session.path, &local).unwrap();
    let mut vault = Vault::open(&session.path, "synthetic-password").unwrap();
    assert!(session.sync(&mut vault).is_err());
    assert_eq!(read_private(&session.path, MAX_FILE).unwrap(), local);
    assert_eq!(session.base_digest, digest(&original));
    assert_eq!(server.join().unwrap().len(), 1);
}

#[test]
fn merge_rejects_remote_with_incompatible_password() {
    let (_dir, drive) = setup();
    let original = encrypted("Original");
    let remote = encrypt(b"<database/>", "another-synthetic-password", 2).unwrap();
    let (drive, server) = serve(
        drive,
        vec![
            (200, metadata("\"remote\"", &remote)),
            (200, metadata("\"remote\"", &remote)),
            (200, remote.clone()),
            (200, metadata("\"remote\"", &remote)),
        ],
    );
    let mut session = session(&drive, &original);
    let mut vault = Vault::open(&session.path, "synthetic-password").unwrap();
    vault.upsert(Some("1"), "Local", &[], "").unwrap();
    vault.save().unwrap();
    let local = read_private(&session.path, MAX_FILE).unwrap();
    assert!(session.sync(&mut vault).is_err());
    assert_eq!(read_private(&session.path, MAX_FILE).unwrap(), local);
    assert_eq!(session.base_digest, digest(&original));
    assert_eq!(server.join().unwrap().len(), 4);
}
