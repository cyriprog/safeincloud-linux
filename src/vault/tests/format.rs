use super::*;

#[test]
fn passkey_type_is_identified_and_preserved_across_lifecycle_actions() {
    let xml = br#"<database xmlns:x="urn:test"><card id="1" type="passkey" title="Passkey"><unknown>opaque</unknown></card><card id="2" type="Passkey"/><card id="3" x:type="passkey"/><card id="4"/><card id="5" type="passkey" archived="true"/><card id="6" type="passkey" deleted="true"/></database>"#;
    let mut vault =
        Vault::from_encrypted("unused", &encrypt(xml, PASSWORD, 2).unwrap(), PASSWORD).unwrap();
    let cards = vault.cards();
    assert!(cards.iter().find(|card| card.id == "1").unwrap().is_passkey);
    for id in ["2", "3", "4"] {
        assert!(!cards.iter().find(|card| card.id == id).unwrap().is_passkey);
        assert!(!vault.card_is_passkey(id).unwrap());
    }
    assert!(vault.archived_cards()[0].is_passkey);
    assert!(vault.trashed_cards()[0].is_passkey);
    assert!(vault.card_is_passkey("1").unwrap());
    assert!(vault.card_is_passkey("missing").is_err());
    vault.set_favorite("1", true).unwrap();
    vault.archive("1").unwrap();
    vault.delete("1").unwrap();
    vault.restore("1").unwrap();
    vault.unarchive("1").unwrap();
    let reopened = Vault::from_encrypted("unused", &vault.encrypted().unwrap(), PASSWORD).unwrap();
    let card = reopened
        .cards()
        .into_iter()
        .find(|card| card.id == "1")
        .unwrap();
    assert!(card.is_passkey && card.favorite);
    assert!(children(reopened.root(), "card")
        .find(|card| attr(card, "id") == "1")
        .unwrap()
        .get_child("unknown")
        .is_some());
}

#[test]
fn reads_unicode_envelopes_written_by_the_predecessor_implementation() {
    let expected = include_bytes!("../../../tests/fixtures/interop.xml");
    for data in [
        include_bytes!("../../../tests/fixtures/python-v1-unicode.bin").as_slice(),
        include_bytes!("../../../tests/fixtures/python-v2-unicode.bin").as_slice(),
    ] {
        assert_eq!(
            decrypt(data, "päss🔒-Interop").unwrap().as_slice(),
            expected
        );
    }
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
