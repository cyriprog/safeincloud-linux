use super::{
    xml::{parse_document, wipe_document},
    MAX_FILE, MAX_XML,
};
use crate::services::i18n::tr;
use aes::{Aes128, Aes192, Aes256};
use anyhow::{anyhow, bail, ensure, Context, Result};
use cbc::cipher::{
    block_padding::{NoPadding, Pkcs7},
    BlockDecryptMut, BlockEncryptMut, KeyIvInit,
};
use flate2::{write::ZlibEncoder, Compression, Decompress, FlushDecompress, Status};
use hmac::{Hmac, Mac};
use pbkdf2::pbkdf2_hmac;
use rand::{rngs::OsRng, RngCore};
use sha1::Sha1;
use sha2::Sha256;
use std::io::Write;
use zeroize::Zeroizing;

pub(super) fn password_bytes(password: &str, version: u8) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(if version == 1 {
        password.encode_utf16().map(|unit| unit as u8).collect()
    } else {
        password.as_bytes().to_vec()
    })
}

fn array<'a>(data: &'a [u8], position: &mut usize) -> Result<&'a [u8]> {
    let length = *data
        .get(*position)
        .ok_or_else(|| anyhow!("{}", tr("Truncated database header")))? as usize;
    *position += 1;
    let end = position
        .checked_add(length)
        .ok_or_else(|| anyhow!("{}", tr("Invalid header")))?;
    let value = data
        .get(*position..end)
        .ok_or_else(|| anyhow!("{}", tr("Truncated database header")))?;
    *position = end;
    Ok(value)
}

pub(super) fn pack(output: &mut Vec<u8>, value: &[u8]) -> Result<()> {
    ensure!(value.len() <= 255, "{}", tr("Invalid header array"));
    output.push(value.len() as u8);
    output.extend_from_slice(value);
    Ok(())
}

fn decrypt_cbc(key: &[u8], iv: &[u8], data: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    ensure!(
        iv.len() == 16 && !data.is_empty() && data.len().is_multiple_of(16),
        "{}",
        tr("Incorrect password or damaged database")
    );
    let result = match key.len() {
        16 => cbc::Decryptor::<Aes128>::new_from_slices(key, iv)
            .map_err(|_| anyhow!("{}", tr("Invalid cipher key")))?
            .decrypt_padded_vec_mut::<NoPadding>(data),
        24 => cbc::Decryptor::<Aes192>::new_from_slices(key, iv)
            .map_err(|_| anyhow!("{}", tr("Invalid cipher key")))?
            .decrypt_padded_vec_mut::<NoPadding>(data),
        32 => cbc::Decryptor::<Aes256>::new_from_slices(key, iv)
            .map_err(|_| anyhow!("{}", tr("Invalid cipher key")))?
            .decrypt_padded_vec_mut::<NoPadding>(data),
        _ => bail!("{}", tr("Invalid payload key")),
    }
    .map_err(|_| anyhow!("{}", tr("Incorrect password or damaged database")))?;
    Ok(Zeroizing::new(result))
}

pub(super) fn encrypt_cbc(key: &[u8], iv: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    Ok(cbc::Encryptor::<Aes256>::new_from_slices(key, iv)
        .map_err(|_| anyhow!("{}", tr("Invalid cipher key")))?
        .encrypt_padded_vec_mut::<Pkcs7>(data))
}

// HMAC's verification uses a constant-time comparison. Neither operand is
// exposed through an ordinary string or byte equality check.
fn verify_key(expected: &[u8], actual: &[u8]) -> Result<()> {
    ensure!(
        actual.len() == expected.len(),
        "{}",
        tr("Incorrect password or damaged key descriptor")
    );
    let mut a = <Hmac<Sha256> as Mac>::new_from_slice(b"SafeInCloud key verification")?;
    a.update(expected);
    let mut b = <Hmac<Sha256> as Mac>::new_from_slice(b"SafeInCloud key verification")?;
    b.update(actual);
    a.verify_slice(&b.finalize().into_bytes())
        .map_err(|_| anyhow!("{}", tr("Incorrect password or damaged key descriptor")))
}

pub fn decrypt(data: &[u8], password: &str) -> Result<Vec<u8>> {
    ensure!(
        data.len() <= MAX_FILE,
        "{}",
        tr("Database exceeds 32 MiB limit")
    );
    ensure!(
        data.len() >= 3 && data[..2] == [5, 5] && matches!(data[2], 1 | 2),
        "{}",
        tr("Unsupported database format/version")
    );
    let mut position = 3;
    let salt = array(data, &mut position)?;
    let iv = array(data, &mut position)?;
    ensure!(
        !salt.is_empty() && iv.len() == 16,
        "{}",
        tr("Invalid outer header")
    );
    let key_salt = array(data, &mut position)?;
    let wrapped = array(data, &mut position)?;
    let mut outer = Zeroizing::new([0u8; 32]);
    pbkdf2_hmac::<Sha1>(
        &password_bytes(password, data[2]),
        salt,
        10_000,
        &mut *outer,
    );
    let descriptor = decrypt_cbc(&*outer, iv, wrapped)?;
    let mut inner_pos = 0;
    let payload_iv = array(&descriptor, &mut inner_pos)?;
    let payload_key = array(&descriptor, &mut inner_pos)?;
    let check = array(&descriptor, &mut inner_pos)?;
    if !check.is_empty() {
        let mut expected = Zeroizing::new([0u8; 32]);
        pbkdf2_hmac::<Sha1>(payload_key, key_salt, 1_000, &mut *expected);
        verify_key(&*expected, check)?;
    }
    let compressed = decrypt_cbc(payload_key, payload_iv, &data[position..])?;
    let mut decoder = Decompress::new(true);
    let mut xml = Zeroizing::new(Vec::new());
    let mut chunk = Zeroizing::new([0u8; 65_536]);
    loop {
        let previous_in = decoder.total_in();
        let previous_out = decoder.total_out();
        let status = decoder
            .decompress(
                &compressed[previous_in as usize..],
                &mut *chunk,
                FlushDecompress::None,
            )
            .context(tr("Invalid compressed database"))?;
        let produced = (decoder.total_out() - previous_out) as usize;
        ensure!(
            xml.len() + produced <= MAX_XML,
            "{}",
            tr("XML exceeds 64 MiB limit")
        );
        xml.extend_from_slice(&chunk[..produced]);
        if status == Status::StreamEnd {
            break;
        }
        ensure!(
            decoder.total_in() > previous_in || produced > 0,
            "{}",
            tr("Truncated compressed database")
        );
    }
    let (mut document, _) = parse_document(&xml)?;
    wipe_document(&mut document);
    Ok(std::mem::take(&mut *xml))
}

pub fn encrypt(xml: &[u8], password: &str, version: u8) -> Result<Vec<u8>> {
    ensure!(
        matches!(version, 1 | 2) && xml.len() <= MAX_XML,
        "{}",
        tr("Unsupported version or oversized XML")
    );
    let mut salt = [0; 64];
    let mut iv = [0; 16];
    let mut key_salt = [0; 64];
    let mut key = Zeroizing::new([0; 32]);
    let mut payload_iv = [0; 16];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut iv);
    OsRng.fill_bytes(&mut key_salt);
    OsRng.fill_bytes(&mut *key);
    OsRng.fill_bytes(&mut payload_iv);
    let mut outer = Zeroizing::new([0; 32]);
    let mut check = Zeroizing::new([0; 32]);
    pbkdf2_hmac::<Sha1>(
        &password_bytes(password, version),
        &salt,
        10_000,
        &mut *outer,
    );
    pbkdf2_hmac::<Sha1>(&*key, &key_salt, 1_000, &mut *check);
    let mut descriptor = Zeroizing::new(Vec::new());
    pack(&mut descriptor, &payload_iv)?;
    pack(&mut descriptor, &*key)?;
    pack(&mut descriptor, &*check)?;
    let mut compressed = Zeroizing::new(Vec::new());
    let mut compressor = ZlibEncoder::new(&mut *compressed, Compression::default());
    compressor.write_all(xml)?;
    compressor.finish()?;
    let mut output = vec![5, 5, version];
    pack(&mut output, &salt)?;
    pack(&mut output, &iv)?;
    pack(&mut output, &key_salt)?;
    pack(&mut output, &encrypt_cbc(&*outer, &iv, &descriptor)?)?;
    output.extend(encrypt_cbc(&*key, &payload_iv, &compressed)?);
    ensure!(
        output.len() <= MAX_FILE,
        "{}",
        tr("Encrypted database exceeds 32 MiB limit")
    );
    Ok(output)
}
