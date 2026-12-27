use super::*;

#[test]
fn offline_cache_preserves_pending_edits_and_prior_baseline() {
    let (_dir, drive) = setup();
    let original = b"\x05\x05original ciphertext";
    let existing = session(&drive, original);
    atomic_private(&existing.path, b"\x05\x05pending ciphertext").unwrap();
    let cached = drive.cached_session().unwrap().unwrap();
    assert_eq!(cached.base_digest, digest(original));
    assert_eq!(cached.etag.as_deref(), Some("\"base\""));
    assert_eq!(
        read_private(&cached.path, MAX_FILE).unwrap(),
        b"\x05\x05pending ciphertext"
    );
    assert!(drive
        .restore_session(PathBuf::from("/arbitrary.db"), cached.state())
        .is_err());
}
#[test]
fn invalid_baseline_and_public_cache_are_not_loaded() {
    let (_dir, drive) = setup();
    let existing = session(&drive, b"\x05\x05ciphertext");
    atomic_private(
        &existing.path.with_extension("sync.json"),
        br#"{"id":"other","etag":"\"base\"","base_digest":"0000"}"#,
    )
    .unwrap();
    assert!(drive.cached_session().unwrap().is_none());
    existing.persist().unwrap();
    fs::set_permissions(&existing.path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(drive.cached_session().unwrap().is_none());
}
#[test]
fn discovery_uses_private_folder_and_prefers_unambiguous_name() {
    let (_dir, drive) = setup();
    let listing = serde_json::json!({"files":[{"id":"synthetic-id","name":"SafeInCloud.db","size":"100"},{"id":"other","name":"unrelated.db","size":"100"},{"id":"too-big","name":"SafeInCloud-other.db","size":(MAX_FILE+1).to_string()}]});
    let (drive, server) = serve(drive, vec![(200, serde_json::to_vec(&listing).unwrap())]);
    let found = drive.discover().unwrap();
    assert_eq!(found, [candidate()]);
    assert_eq!(drive.preferred(&found).unwrap(), candidate());
    let request = String::from_utf8(server.join().unwrap().remove(0)).unwrap();
    assert!(request.contains("spaces=appDataFolder"));
    assert!(drive
        .preferred(&[
            Candidate {
                id: "a".into(),
                name: "SafeInCloud-A.db".into()
            },
            Candidate {
                id: "b".into(),
                name: "SafeInCloud-B.db".into()
            }
        ])
        .is_none());
}
#[test]
fn download_race_cannot_replace_cache() {
    let (_dir, drive) = setup();
    let existing = session(&drive, b"\x05\x05original");
    let remote = b"\x05\x05downloaded";
    let (drive, server) = serve(
        drive,
        vec![
            (200, metadata("\"before\"", remote)),
            (200, remote.to_vec()),
            (200, metadata("\"after\"", remote)),
        ],
    );
    assert!(drive.open_candidate(candidate()).is_err());
    assert_eq!(
        read_private(&existing.path, MAX_FILE).unwrap(),
        b"\x05\x05original"
    );
    assert_eq!(server.join().unwrap().len(), 3);
}
#[test]
fn new_remote_download_never_discards_offline_edits() {
    let (_dir, drive) = setup();
    let existing = session(&drive, b"\x05\x05original");
    atomic_private(&existing.path, b"\x05\x05offline edits").unwrap();
    let remote = b"\x05\x05remote edits";
    let (drive, server) = serve(
        drive,
        vec![
            (200, metadata("\"remote\"", remote)),
            (200, remote.to_vec()),
            (200, metadata("\"remote\"", remote)),
        ],
    );
    let reopened = drive.open_candidate(candidate()).unwrap();
    assert_eq!(reopened.base_digest, existing.base_digest);
    assert_eq!(reopened.etag, existing.etag);
    assert_eq!(
        read_private(&reopened.path, MAX_FILE).unwrap(),
        b"\x05\x05offline edits"
    );
    server.join().unwrap();
}
#[test]
fn strong_etag_and_ciphertext_bounds_are_required() {
    for tag in ["", "*", "W/\"weak\"", "unquoted", "\"injected\r\nheader\""] {
        assert!(require_etag(tag).is_err());
    }
    assert!(require_etag("\"strong\"").is_ok());
    assert!(check_encrypted(b"plaintext").is_err());
    assert!(
        Drive::checked_response(reqwest::blocking::get("http://127.0.0.1:1"), MAX_JSON).is_err()
    );
}
