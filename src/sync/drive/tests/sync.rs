use super::*;

#[test]
fn conditional_upload_412_retains_local_ciphertext_and_recovery() {
    let (_dir, drive) = setup();
    let original = encrypted("Original");
    let (drive, server) = serve(
        drive,
        vec![
            (200, metadata("\"base\"", &original)),
            (412, b"synthetic provider payload must not escape".to_vec()),
        ],
    );
    let mut session = session(&drive, &original);
    let mut vault = Vault::open(&session.path, "synthetic-password").unwrap();
    vault.set_favorite("1", true).unwrap();
    let error = session.sync(&mut vault).err().unwrap().to_string();
    assert!(error.contains("not overwritten"));
    assert!(!error.contains("provider payload"));
    assert!(!vault.dirty);
    let local = read_private(&session.path, MAX_FILE).unwrap();
    assert_ne!(local, original);
    assert_eq!(session.base_digest, digest(&original));
    assert!(fs::read_dir(drive.data_directory())
        .unwrap()
        .any(|entry| entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with("pending-upload-")));
    let requests = server.join().unwrap();
    let upload = String::from_utf8_lossy(&requests[1]);
    assert!(upload.starts_with("PUT /v2/files/synthetic-id?"));
    assert!(upload.to_ascii_lowercase().contains("if-match: \"base\""));
    assert!(requests[1].ends_with(&local));
}
#[test]
fn newer_remote_pulls_only_when_local_is_clean_and_validated() {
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
    session.sync(&mut vault).unwrap();
    assert_eq!(vault.cards()[0].title, "Remote");
    assert_eq!(read_private(&session.path, MAX_FILE).unwrap(), remote);
    assert_eq!(session.base_digest, digest(&remote));
    assert!(fs::read_dir(drive.data_directory())
        .unwrap()
        .any(|entry| entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with("vault-backup-")));
    server.join().unwrap();
}
#[test]
fn wrong_password_remote_is_never_installed() {
    let (_dir, drive) = setup();
    let original = encrypted("Original");
    let remote = encrypt(b"<database/>", "other-password", 2).unwrap();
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
    assert!(session.sync(&mut vault).is_err());
    assert_eq!(read_private(&session.path, MAX_FILE).unwrap(), original);
    assert_eq!(vault.cards()[0].title, "Original");
    assert_eq!(session.etag.as_deref(), Some("\"base\""));
    server.join().unwrap();
}
#[test]
fn successful_upload_commits_only_confirmed_ciphertext_baseline() {
    let (_dir, drive) = setup();
    let original = encrypted("Original");
    let mut session = session(&drive, &original);
    let mut vault = Vault::open(&session.path, "synthetic-password").unwrap();
    vault.set_favorite("1", true).unwrap();
    vault.save().unwrap();
    let local = read_private(&session.path, MAX_FILE).unwrap();
    let (drive, server) = serve(
        drive,
        vec![
            (200, metadata("\"base\"", &original)),
            (200, b"{}".to_vec()),
            (200, metadata("\"uploaded\"", &local)),
        ],
    );
    session.drive = drive.clone();
    session.sync(&mut vault).unwrap();
    assert_eq!(session.etag.as_deref(), Some("\"uploaded\""));
    assert_eq!(session.base_digest, digest(&local));
    assert_eq!(
        drive.cached_session().unwrap().unwrap().base_digest,
        digest(&local)
    );
    assert!(!fs::read_dir(drive.data_directory())
        .unwrap()
        .any(|entry| entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with("pending-upload-")));
    let requests = server.join().unwrap();
    assert_eq!(requests.len(), 3);
    assert!(requests[1].ends_with(&local));
}
#[test]
fn interrupted_upload_adopts_matching_remote_without_reupload() {
    let (_dir, drive) = setup();
    let original = encrypted("Original");
    let mut session = session(&drive, &original);
    let local = encrypted("Already uploaded");
    atomic_private(&session.path, &local).unwrap();
    let mut vault = Vault::open(&session.path, "synthetic-password").unwrap();
    let (drive, server) = serve(
        drive,
        vec![(200, metadata("\"uploaded-before-lock\"", &local))],
    );
    session.drive = drive;
    session.sync(&mut vault).unwrap();
    assert_eq!(session.base_digest, digest(&local));
    assert_eq!(session.etag.as_deref(), Some("\"uploaded-before-lock\""));
    assert_eq!(server.join().unwrap().len(), 1);
}
#[test]
fn conflict_choices_revalidate_remote_and_preserve_both_ciphertexts() {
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
    assert_eq!(pending.conflicts.len(), 1);
    let local = read_private(&session.path, MAX_FILE).unwrap();
    assert_eq!(server.join().unwrap().len(), 4);
    let (drive, server) = serve(
        drive,
        vec![
            (200, metadata("\"remote\"", &remote)),
            (200, b"{}".to_vec()),
            (0, Vec::new()),
        ],
    );
    session.drive = drive.clone();
    let choices = [("1".to_string(), MergeChoice::Local)]
        .into_iter()
        .collect();
    assert!(matches!(
        session
            .resolve_merge(&mut vault, pending, &choices)
            .unwrap(),
        SyncResult::Completed(_)
    ));
    assert_eq!(vault.cards()[0].title, "Local");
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
            if let Ok(bytes) = read_private(&entry.path(), MAX_FILE) {
                found_local |= bytes == local;
                found_remote |= bytes == remote;
            }
        }
    }
    assert!(found_local && found_remote);
    assert_eq!(server.join().unwrap().len(), 3);
}
