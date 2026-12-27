use super::*;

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
