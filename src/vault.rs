//! SafeInCloud's legacy two-layer encrypted database and lossless XML editing.
//!
//! Format interoperability is based on Max Schmitt's MIT-licensed
//! golang-safe-in-cloud. See THIRD_PARTY_LICENSE. CBC provides no authenticity.
use crate::i18n::tr;
use aes::{Aes128, Aes192, Aes256};
use anyhow::{anyhow, bail, ensure, Context, Result};
use cbc::cipher::{
    block_padding::{NoPadding, Pkcs7},
    BlockDecryptMut, BlockEncryptMut, KeyIvInit,
};
use flate2::{write::ZlibEncoder, Compression, Decompress, FlushDecompress, Status};
use hmac::{Hmac, Mac};
use pbkdf2::pbkdf2_hmac;
use rand::{rngs::OsRng, Rng, RngCore};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::{
    fs::{File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
use xml::reader::{EventReader, XmlEvent};
use xmltree::{Element, EmitterConfig, ParserConfig, XMLNode};
use zeroize::{Zeroize, Zeroizing};

#[path = "vault_merge.rs"]
mod merge;
pub(crate) use merge::MergeOutcome;
pub use merge::{MergeChoice, MergeConflict, MergeItem};

pub const MAX_FILE: usize = 32 * 1024 * 1024;
pub const MAX_XML: usize = 64 * 1024 * 1024;
const EXPIRING_WITHIN_DAYS: i64 = 30;
const MILLIS_PER_DAY: i64 = 86_400_000;

#[derive(Clone)]
pub struct Field {
    pub name: String,
    pub kind: String,
    pub password: bool,
    pub value: String,
}
impl Field {
    pub fn effective_kind(&self) -> &str {
        if self.password {
            "password"
        } else {
            &self.kind
        }
    }
}
#[derive(Clone)]
pub struct Card {
    pub id: String,
    pub title: String,
    pub fields: Vec<Field>,
    pub expiration: Option<Expiration>,
    pub notes: String,
    pub favorite: bool,
    pub archived: bool,
    pub deleted: bool,
    pub label_ids: Vec<String>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Expiration {
    pub expires_at_millis: i64,
    pub status: ExpirationStatus,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExpirationStatus {
    Expired,
    Expiring,
}
#[derive(Clone)]
pub struct Label {
    pub id: String,
    pub name: String,
}

fn unix_time_millis() -> i64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(duration) => duration.as_millis().min(i64::MAX as u128) as i64,
        Err(error) => -(error.duration().as_millis().min(i64::MAX as u128) as i64),
    }
}

fn is_expiry_name(name: &str) -> bool {
    let name = name.to_lowercase();
    ["expir", "ablauf", "scade", "истеч", "истек", "vervalt"]
        .iter()
        .any(|needle| name.contains(needle))
}

fn numeric_component(value: &str) -> Option<u32> {
    let value = value.trim();
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}

fn expiry_year(value: &str) -> Option<i32> {
    let value = value.trim();
    let year = numeric_component(value)? as i32;
    match value.len() {
        2 => Some(if year < 70 { year + 2000 } else { year + 1900 }),
        4 => Some(year),
        _ => None,
    }
}

fn days_in_month(year: i32, month: u32) -> Option<u32> {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => Some(31),
        4 | 6 | 9 | 11 => Some(30),
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => Some(29),
        2 => Some(28),
        _ => None,
    }
}

fn expiry_at_end_of_day(year: i32, month: u32, day: u32) -> Option<i64> {
    if !(1970..=9999).contains(&year) || day == 0 || day > days_in_month(year, month)? {
        return None;
    }
    // SAFETY: every field of libc::tm admits a zero value.
    let mut local_date = unsafe { std::mem::zeroed::<libc::tm>() };
    local_date.tm_year = year.checked_sub(1900)?;
    local_date.tm_mon = i32::try_from(month.checked_sub(1)?).ok()?;
    local_date.tm_mday = i32::try_from(day).ok()?;
    local_date.tm_hour = 23;
    local_date.tm_min = 59;
    local_date.tm_sec = 59;
    local_date.tm_isdst = -1;
    // SAFETY: the validated date fields form a valid local broken-down time.
    let seconds = unsafe { libc::mktime(&mut local_date) };
    if seconds == -1 {
        return None;
    }
    i64::try_from(i128::from(seconds).checked_mul(1_000)?).ok()
}

fn month_first_locale() -> bool {
    ["LC_ALL", "LC_TIME", "LANG"]
        .iter()
        .find_map(|name| std::env::var(name).ok().filter(|locale| !locale.is_empty()))
        .and_then(|locale| {
            locale
                .split(['.', '@'])
                .next()
                .and_then(|locale| locale.rsplit(['_', '-']).next())
                .map(str::to_ascii_uppercase)
        })
        .is_some_and(|country| matches!(country.as_str(), "US" | "PH"))
}

fn parse_korean_expiry(value: &str) -> Option<(i32, u32, u32)> {
    let parts: Vec<_> = value.strip_suffix('.')?.split('.').map(str::trim).collect();
    if parts.len() != 3 || parts[0].len() != 2 {
        return None;
    }
    Some((
        expiry_year(parts[0])?,
        numeric_component(parts[1])?,
        numeric_component(parts[2])?,
    ))
}

fn parse_expiry_date(value: &str, month_first: bool) -> Option<i64> {
    let value = value.trim();
    if value.len() == 4 && numeric_component(value).is_some() {
        let year = expiry_year(value)?;
        return expiry_at_end_of_day(year, 12, 31);
    }
    if let Some((year, month, day)) = parse_korean_expiry(value) {
        return expiry_at_end_of_day(year, month, day);
    }

    let parts: Vec<_> = value.split(['-', '/', '.']).map(str::trim).collect();
    match parts.as_slice() {
        [month, year] if matches!(year.len(), 2 | 4) => {
            let month = numeric_component(month)?;
            let year = expiry_year(year)?;
            expiry_at_end_of_day(year, month, days_in_month(year, month)?)
        }
        [year, month, day] if year.len() == 4 => expiry_at_end_of_day(
            expiry_year(year)?,
            numeric_component(month)?,
            numeric_component(day)?,
        ),
        [first, second, year] if matches!(year.len(), 2 | 4) => {
            let first = numeric_component(first)?;
            let second = numeric_component(second)?;
            let year = expiry_year(year)?;
            let day_month_order = {
                let day_month_valid = days_in_month(year, second)
                    .is_some_and(|last_day| (1..=last_day).contains(&first));
                let month_day_valid = days_in_month(year, first)
                    .is_some_and(|last_day| (1..=last_day).contains(&second));
                if day_month_valid {
                    true
                } else if month_day_valid {
                    false
                } else {
                    !month_first
                }
            };
            if day_month_order {
                expiry_at_end_of_day(year, second, first)
            } else {
                expiry_at_end_of_day(year, first, second)
            }
        }
        _ => None,
    }
}

fn expiration_status(expires_at_millis: i64, now_millis: i64) -> Option<ExpirationStatus> {
    if expires_at_millis < now_millis {
        Some(ExpirationStatus::Expired)
    } else if expires_at_millis > now_millis
        && i128::from(expires_at_millis)
            < i128::from(now_millis) + i128::from(EXPIRING_WITHIN_DAYS * MILLIS_PER_DAY)
    {
        Some(ExpirationStatus::Expiring)
    } else {
        None
    }
}

fn expiration_for_card(card: &Element, now_millis: i64) -> Option<Expiration> {
    let expires_at_millis = children(card, "field")
        .filter(|field| {
            if flag(field, "password") {
                return false;
            }
            match attr(field, "type").as_str() {
                "expiry" => true,
                "date" => is_expiry_name(&attr(field, "name")),
                _ => false,
            }
        })
        .filter_map(|field| parse_expiry_date(&text(field), month_first_locale()))
        .max()?;
    Some(Expiration {
        expires_at_millis,
        status: expiration_status(expires_at_millis, now_millis)?,
    })
}

pub struct Vault {
    pub path: PathBuf,
    pub dirty: bool,
    pub last_backup: Option<PathBuf>,
    password: Zeroizing<String>,
    version: u8,
    document: Vec<XMLNode>,
    root_index: usize,
    snapshot: [u8; 32],
}

fn password_bytes(password: &str, version: u8) -> Zeroizing<Vec<u8>> {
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

fn pack(output: &mut Vec<u8>, value: &[u8]) -> Result<()> {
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

fn encrypt_cbc(key: &[u8], iv: &[u8], data: &[u8]) -> Result<Vec<u8>> {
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

/// Reject DTDs and bound nesting before xmltree's recursive tree construction.
fn check_xml_limits(xml: &[u8]) -> Result<()> {
    let text = std::str::from_utf8(xml).context(tr("Database XML must be UTF-8"))?;
    ensure!(xml.len() <= MAX_XML, "{}", tr("XML exceeds 64 MiB limit"));
    let mut rest = text;
    let mut depth = 0usize;
    let mut elements = 0usize;
    while let Some(start) = rest.find('<') {
        rest = &rest[start..];
        let special = if rest.starts_with("<!--") {
            Some(("-->", 4))
        } else if rest.starts_with("<![CDATA[") {
            Some(("]]>", 9))
        } else if rest.starts_with("<?") {
            Some(("?>", 2))
        } else {
            None
        };
        if let Some((end, offset)) = special {
            let stop = rest[offset..]
                .find(end)
                .ok_or_else(|| anyhow!("{}", tr("Invalid XML")))?
                + offset
                + end.len();
            rest = &rest[stop..];
            continue;
        }
        ensure!(
            !rest.starts_with("<!"),
            "{}",
            tr("DTD and entity declarations are forbidden")
        );
        let mut quote = None;
        let mut stop = None;
        for (i, ch) in rest.bytes().enumerate().skip(1) {
            if let Some(q) = quote {
                if ch == q {
                    quote = None;
                }
            } else if ch == b'\'' || ch == b'"' {
                quote = Some(ch);
            } else if ch == b'>' {
                stop = Some(i);
                break;
            }
        }
        let stop = stop.ok_or_else(|| anyhow!("{}", tr("Invalid XML")))?;
        if rest.starts_with("</") {
            depth = depth
                .checked_sub(1)
                .ok_or_else(|| anyhow!("{}", tr("Invalid XML nesting")))?;
        } else {
            elements += 1;
            ensure!(elements <= 250_000, "{}", tr("Too many XML elements"));
            if !rest[..stop].trim_end().ends_with('/') {
                depth += 1;
            }
            ensure!(depth <= 128, "{}", tr("XML nesting exceeds limit"));
        }
        rest = &rest[stop + 1..];
    }
    ensure!(depth == 0, "{}", tr("Invalid XML nesting"));
    Ok(())
}

fn parse_document(xml: &[u8]) -> Result<(Vec<XMLNode>, usize)> {
    check_xml_limits(xml)?;
    let config = ParserConfig::new()
        .ignore_comments(false)
        .trim_whitespace(false)
        .whitespace_to_characters(true)
        .cdata_to_characters(false);
    // xmltree's built-in parser strips attribute prefixes. Build its tree from
    // events ourselves so future namespaced attributes remain intact.
    let mut document = Vec::new();
    let mut stack: Vec<Element> = Vec::new();
    for event in EventReader::new_with_config(xml, config) {
        let node = match event.context(tr("Invalid database XML"))? {
            XmlEvent::StartElement {
                name,
                attributes,
                namespace,
            } => {
                let mut element = Element::new(&name.local_name);
                element.prefix = name.prefix;
                element.namespace = name.namespace;
                element.namespaces = Some(namespace);
                for attribute in attributes {
                    let name = attribute
                        .name
                        .prefix
                        .map(|p| format!("{p}:{}", attribute.name.local_name))
                        .unwrap_or(attribute.name.local_name);
                    element.attributes.insert(name, attribute.value);
                }
                stack.push(element);
                continue;
            }
            XmlEvent::EndElement { .. } => XMLNode::Element(
                stack
                    .pop()
                    .ok_or_else(|| anyhow!("{}", tr("Invalid XML nesting")))?,
            ),
            XmlEvent::Characters(s) | XmlEvent::Whitespace(s) => XMLNode::Text(s),
            XmlEvent::CData(s) => XMLNode::CData(s),
            XmlEvent::Comment(s) => XMLNode::Comment(s),
            XmlEvent::ProcessingInstruction { name, data } => {
                XMLNode::ProcessingInstruction(name, data)
            }
            XmlEvent::StartDocument { .. } | XmlEvent::EndDocument => continue,
        };
        if let Some(parent) = stack.last_mut() {
            parent.children.push(node);
        } else {
            document.push(node);
        }
    }
    let roots: Vec<usize> = document
        .iter()
        .enumerate()
        .filter_map(|(i, n)| n.as_element().map(|_| i))
        .collect();
    ensure!(
        roots.len() == 1,
        "{}",
        tr("Expected one XML document element")
    );
    let index = roots[0];
    let root = document[index].as_element().unwrap();
    ensure!(
        root.name == "database" && root.namespace.is_none(),
        "{}",
        tr("Unexpected XML document")
    );
    Ok((document, index))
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

fn read_bounded(path: &Path) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    File::open(path)
        .with_context(|| tr("Cannot open {path}").replace("{path}", &path.display().to_string()))?
        .take((MAX_FILE + 1) as u64)
        .read_to_end(&mut data)?;
    ensure!(
        data.len() <= MAX_FILE,
        "{}",
        tr("Database exceeds 32 MiB limit")
    );
    Ok(data)
}
fn digest(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}
fn attr(element: &Element, key: &str) -> String {
    element.attributes.get(key).cloned().unwrap_or_default()
}
fn flag(element: &Element, key: &str) -> bool {
    element
        .attributes
        .get(key)
        .is_some_and(|s| s.eq_ignore_ascii_case("true"))
}
fn text(element: &Element) -> String {
    element
        .children
        .iter()
        .take_while(|node| !matches!(node, XMLNode::Element(_)))
        .filter_map(|node| match node {
            XMLNode::Text(s) | XMLNode::CData(s) => Some(s.as_str()),
            _ => None,
        })
        .collect()
}
fn known(element: &Element, name: &str) -> bool {
    element.name == name && element.namespace.is_none() && element.prefix.is_none()
}
fn children<'a>(element: &'a Element, name: &'a str) -> impl Iterator<Item = &'a Element> {
    element
        .children
        .iter()
        .filter_map(XMLNode::as_element)
        .filter(move |e| known(e, name))
}

fn set_text(element: &mut Element, value: &str) {
    // Replace the element's leading text, retaining nested unknown nodes and tails.
    let end = element
        .children
        .iter()
        .position(|node| matches!(node, XMLNode::Element(_)))
        .unwrap_or(element.children.len());
    let mut insertion = None;
    let mut index = 0;
    while index < end.min(element.children.len()) {
        if matches!(
            element.children[index],
            XMLNode::Text(_) | XMLNode::CData(_)
        ) {
            if insertion.is_none() {
                insertion = Some(index);
            }
            let mut removed = element.children.remove(index);
            wipe_node(&mut removed);
        } else {
            index += 1;
        }
        // Stop when removal reaches the first nested element.
        if element
            .children
            .get(index)
            .is_some_and(|n| matches!(n, XMLNode::Element(_)))
        {
            break;
        }
    }
    element
        .children
        .insert(insertion.unwrap_or(0), XMLNode::Text(value.to_owned()));
}

fn stamp(element: &mut Element) {
    let old = element
        .attributes
        .get("time_stamp")
        .and_then(|s| s.parse::<u128>().ok())
        .unwrap_or(0);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    let next = now.max(old.saturating_add(2));
    if element
        .attributes
        .get("first_stamp")
        .is_none_or(String::is_empty)
    {
        let first = element
            .attributes
            .get("prev_stamp")
            .filter(|s| !s.is_empty())
            .cloned()
            .unwrap_or_else(|| {
                if old == 0 {
                    next.to_string()
                } else {
                    old.to_string()
                }
            });
        element.attributes.insert("first_stamp".into(), first);
    }
    element
        .attributes
        .insert("time_stamp".into(), next.to_string());
}

fn write_document(document: &[XMLNode], output: &mut impl Write, formatted: bool) -> Result<()> {
    let mut first = true;
    for node in document {
        if formatted {
            if matches!(node, XMLNode::Text(text) if text.trim().is_empty()) {
                continue;
            }
            if !first {
                writeln!(output)?;
            }
            first = false;
        }
        match node {
            XMLNode::Element(e) => e.write_with_config(
                &mut *output,
                EmitterConfig::new()
                    .write_document_declaration(false)
                    .autopad_comments(false),
            )?,
            XMLNode::Comment(s) => write!(output, "<!--{}-->", s)?,
            XMLNode::ProcessingInstruction(name, data) => {
                write!(output, "<?{}", name)?;
                if let Some(s) = data {
                    write!(output, " {}", s)?;
                }
                write!(output, "?>")?;
            }
            XMLNode::Text(s) => output.write_all(s.as_bytes())?,
            XMLNode::CData(s) => write!(output, "<![CDATA[{}]]>", s)?,
        }
    }
    if formatted {
        writeln!(output)?;
    }
    Ok(())
}

#[cfg(debug_assertions)]
#[derive(Clone, Copy)]
enum ExportContext {
    Document,
    Database,
    Card,
    Label,
    Field,
    LabelId,
    History,
    Unknown,
}

#[cfg(debug_assertions)]
fn redact_node(node: &mut XMLNode, context: ExportContext) {
    const REDACTED: &str = "[REDACTED]";
    match node {
        XMLNode::Element(element) => {
            let context = if element.name == "history" {
                ExportContext::History
            } else {
                context
            };
            for (name, value) in &mut element.attributes {
                let keep = !matches!(context, ExportContext::History)
                    && (matches!(name.rsplit(':').next(), Some("id" | "autofill" | "color"))
                        || match context {
                            ExportContext::Card => matches!(name.as_str(), "id" | "title"),
                            ExportContext::Label => matches!(name.as_str(), "id" | "name"),
                            ExportContext::Field => matches!(name.as_str(), "name" | "type"),
                            _ => false,
                        }
                        || (matches!(context, ExportContext::Card | ExportContext::Label)
                            && matches!(
                                name.as_str(),
                                "archived" | "deleted" | "template" | "star"
                            )
                            && (value.eq_ignore_ascii_case("true")
                                || value.eq_ignore_ascii_case("false"))));
                if !keep {
                    value.zeroize();
                    value.push_str(REDACTED);
                }
            }
            let mut leading = true;
            for child in &mut element.children {
                if child.as_element().is_some() {
                    leading = false;
                }
                let child_context = match child.as_element() {
                    _ if matches!(context, ExportContext::History) => ExportContext::History,
                    Some(e) if matches!(context, ExportContext::Database) && known(e, "card") => {
                        ExportContext::Card
                    }
                    Some(e) if matches!(context, ExportContext::Database) && known(e, "label") => {
                        ExportContext::Label
                    }
                    Some(e) if matches!(context, ExportContext::Card) && known(e, "field") => {
                        ExportContext::Field
                    }
                    Some(e) if matches!(context, ExportContext::Card) && known(e, "label_id") => {
                        ExportContext::LabelId
                    }
                    None if matches!(context, ExportContext::Database | ExportContext::Card) => {
                        context
                    }
                    _ => ExportContext::Unknown,
                };
                if matches!(context, ExportContext::LabelId)
                    && leading
                    && matches!(child, XMLNode::Text(_) | XMLNode::CData(_))
                {
                    continue;
                }
                redact_node(child, child_context);
            }
        }
        XMLNode::Text(value) => {
            if !matches!(
                context,
                ExportContext::Document | ExportContext::Database | ExportContext::Card
            ) || !value.trim().is_empty()
            {
                value.zeroize();
                value.push_str(REDACTED);
            }
        }
        XMLNode::CData(value) => {
            value.zeroize();
            value.push_str(REDACTED);
        }
        XMLNode::Comment(value) => {
            value.zeroize();
            value.push_str(REDACTED);
        }
        XMLNode::ProcessingInstruction(_, data) => {
            if let Some(value) = data {
                value.zeroize();
                value.push_str(REDACTED);
            }
        }
    }
}

#[cfg(debug_assertions)]
fn indent_export(element: &mut Element, depth: usize) {
    if element.name == "history" {
        return;
    }
    for child in &mut element.children {
        if let Some(child) = child.as_mut_element() {
            indent_export(child, depth + 1);
        }
    }
    if matches!(element.name.as_str(), "field" | "notes" | "label_id")
        || !element.children.iter().any(|child| {
            matches!(
                child,
                XMLNode::Element(_) | XMLNode::Comment(_) | XMLNode::ProcessingInstruction(_, _)
            )
        })
        || !element.children.iter().all(|child| match child {
            XMLNode::Text(value) => value.trim().is_empty(),
            XMLNode::CData(_) => false,
            _ => true,
        })
    {
        return;
    }
    let mut formatted = Vec::new();
    for mut child in std::mem::take(&mut element.children) {
        if matches!(&child, XMLNode::Text(value) if value.trim().is_empty()) {
            wipe_node(&mut child);
            continue;
        }
        formatted.push(XMLNode::Text(format!("\n{}", "  ".repeat(depth + 1))));
        formatted.push(child);
    }
    formatted.push(XMLNode::Text(format!("\n{}", "  ".repeat(depth))));
    element.children = formatted;
}

impl Vault {
    pub fn open(path: impl AsRef<Path>, password: &str) -> Result<Self> {
        Self::from_encrypted(path.as_ref(), &read_bounded(path.as_ref())?, password)
    }
    pub fn from_encrypted(path: impl AsRef<Path>, data: &[u8], password: &str) -> Result<Self> {
        let xml = Zeroizing::new(decrypt(data, password)?);
        let (document, root_index) = parse_document(&xml)?;
        Ok(Self {
            path: path.as_ref().to_path_buf(),
            dirty: false,
            last_backup: None,
            password: Zeroizing::new(password.to_owned()),
            version: data[2],
            document,
            root_index,
            snapshot: digest(data),
        })
    }
    fn root(&self) -> &Element {
        self.document[self.root_index].as_element().unwrap()
    }
    fn root_mut(&mut self) -> &mut Element {
        self.document[self.root_index].as_mut_element().unwrap()
    }
    fn card_mut(&mut self, id: &str) -> Result<&mut Element> {
        self.root_mut()
            .children
            .iter_mut()
            .filter_map(XMLNode::as_mut_element)
            .find(|e| known(e, "card") && e.attributes.get("id").is_some_and(|value| value == id))
            .ok_or_else(|| anyhow!("{}", tr("Card no longer exists")))
    }
    fn cards_matching(&self, predicate: impl Fn(&Element) -> bool) -> Vec<Card> {
        self.cards_matching_at(predicate, unix_time_millis())
    }
    fn cards_matching_at(
        &self,
        predicate: impl Fn(&Element) -> bool,
        now_millis: i64,
    ) -> Vec<Card> {
        children(self.root(), "card")
            .filter(|e| predicate(e))
            .map(|e| Card {
                id: attr(e, "id"),
                title: attr(e, "title"),
                favorite: flag(e, "star"),
                archived: flag(e, "archived"),
                deleted: flag(e, "deleted"),
                fields: children(e, "field")
                    .map(|f| Field {
                        name: attr(f, "name"),
                        kind: attr(f, "type"),
                        password: flag(f, "password"),
                        value: text(f),
                    })
                    .collect(),
                expiration: expiration_for_card(e, now_millis),
                notes: children(e, "notes").next().map(text).unwrap_or_default(),
                label_ids: children(e, "label_id").map(text).collect(),
            })
            .collect()
    }
    pub fn cards(&self) -> Vec<Card> {
        self.cards_matching(|e| !flag(e, "template") && !flag(e, "deleted") && !flag(e, "archived"))
    }
    pub fn archived_cards(&self) -> Vec<Card> {
        self.cards_matching(|e| !flag(e, "template") && !flag(e, "deleted") && flag(e, "archived"))
    }
    pub fn trashed_cards(&self) -> Vec<Card> {
        self.cards_matching(|e| flag(e, "deleted"))
    }
    pub fn expiring_cards(&self) -> Vec<Card> {
        self.expiring_cards_at(unix_time_millis())
    }
    fn expiring_cards_at(&self, now_millis: i64) -> Vec<Card> {
        self.cards_matching_at(
            |e| !flag(e, "template") && !flag(e, "deleted") && !flag(e, "archived"),
            now_millis,
        )
        .into_iter()
        .filter(|card| card.expiration.is_some())
        .collect()
    }
    pub fn labels(&self) -> Vec<Label> {
        children(self.root(), "label")
            .filter(|e| !flag(e, "deleted"))
            .map(|e| Label {
                id: attr(e, "id"),
                name: attr(e, "name"),
            })
            .collect()
    }
    pub fn upsert(
        &mut self,
        id: Option<&str>,
        title: &str,
        fields: &[Field],
        notes: &str,
    ) -> Result<String> {
        let ident = if let Some(id) = id {
            id.to_owned()
        } else {
            let ident = loop {
                let candidate = OsRng.gen_range(1..2_147_483_647u32).to_string();
                if !self
                    .root()
                    .children
                    .iter()
                    .filter_map(XMLNode::as_element)
                    .any(|e| e.attributes.get("id") == Some(&candidate))
                {
                    break candidate;
                }
            };
            let mut card = Element::new("card");
            card.attributes.insert("id".into(), ident.clone());
            card.attributes.insert("symbol".into(), "key".into());
            card.attributes.insert("color".into(), "gray".into());
            self.root_mut().children.push(XMLNode::Element(card));
            ident
        };
        let card = self.card_mut(&ident)?;
        card.attributes.insert("title".into(), title.into());
        let insertion = card
            .children
            .iter()
            .position(|n| n.as_element().is_some_and(|e| known(e, "field")))
            .unwrap_or(0);
        let mut existing: Vec<Element> = Vec::new();
        let mut retained = Vec::new();
        for node in std::mem::take(&mut card.children) {
            match node {
                XMLNode::Element(e) if known(&e, "field") => existing.push(e),
                other => retained.push(other),
            }
        }
        let mut replacements = Vec::new();
        for field in fields {
            let mut node = if let Some(i) = existing
                .iter()
                .position(|e| e.attributes.get("name") == Some(&field.name))
            {
                existing.remove(i)
            } else if !existing.is_empty() {
                existing.remove(0)
            } else {
                Element::new("field")
            };
            node.attributes.insert("name".into(), field.name.clone());
            node.attributes.insert("type".into(), field.kind.clone());
            if field.password && !flag(&node, "password") {
                node.attributes.insert("password".into(), "true".into());
            } else if !field.password && flag(&node, "password") {
                node.attributes.remove("password");
            }
            set_text(&mut node, &field.value);
            replacements.push(XMLNode::Element(node));
        }
        for mut discarded in existing {
            wipe_element(&mut discarded);
        }
        retained.splice(insertion..insertion, replacements);
        card.children = retained;
        if children(card, "notes").next().is_none() {
            card.children.push(XMLNode::Element(Element::new("notes")));
        }
        let note = card
            .children
            .iter_mut()
            .filter_map(XMLNode::as_mut_element)
            .find(|e| known(e, "notes"))
            .unwrap();
        set_text(note, notes);
        stamp(card);
        self.dirty = true;
        Ok(ident)
    }
    pub fn set_favorite(&mut self, id: &str, favorite: bool) -> Result<()> {
        let card = self.card_mut(id)?;
        card.attributes.insert("star".into(), favorite.to_string());
        stamp(card);
        self.dirty = true;
        Ok(())
    }
    pub fn delete(&mut self, id: &str) -> Result<()> {
        if flag(self.card_mut(id)?, "deleted") {
            return self.delete_card_and_add_ghost(id);
        }
        let card = self.card_mut(id)?;
        card.attributes.insert("deleted".into(), "true".into());
        stamp(card);
        self.dirty = true;
        Ok(())
    }
    pub fn archive(&mut self, id: &str) -> Result<()> {
        let card = self.card_mut(id)?;
        card.attributes.remove("deleted");
        card.attributes.insert("archived".into(), "true".into());
        stamp(card);
        self.dirty = true;
        Ok(())
    }
    pub fn unarchive(&mut self, id: &str) -> Result<()> {
        let card = self.card_mut(id)?;
        card.attributes.remove("archived");
        stamp(card);
        self.dirty = true;
        Ok(())
    }
    pub fn restore(&mut self, id: &str) -> Result<()> {
        let card = self.card_mut(id)?;
        card.attributes.remove("deleted");
        stamp(card);
        self.dirty = true;
        Ok(())
    }
    pub fn empty_trash(&mut self) -> Result<usize> {
        let mut ids: Vec<_> = children(self.root(), "card")
            .filter(|card| flag(card, "deleted"))
            .map(|card| attr(card, "id"))
            .collect();
        ids.sort_unstable();
        ids.dedup();
        for id in &ids {
            self.delete_card_and_add_ghost(id)?;
        }
        Ok(ids.len())
    }
    fn delete_card_and_add_ghost(&mut self, id: &str) -> Result<()> {
        let matches_id = |node: &XMLNode| {
            node.as_element().is_some_and(|element| {
                (known(element, "card") || known(element, "ghost"))
                    && element
                        .attributes
                        .get("id")
                        .is_some_and(|value| value == id)
            })
        };
        let first = self
            .root()
            .children
            .iter()
            .position(matches_id)
            .ok_or_else(|| anyhow!("{}", tr("Card no longer exists")))?;
        let root = self.root_mut();
        let mut index = 0;
        let mut insertion = first;
        while index < root.children.len() {
            if matches_id(&root.children[index]) {
                let mut removed = root.children.remove(index);
                wipe_node(&mut removed);
                if index < insertion {
                    insertion -= 1;
                }
            } else {
                index += 1;
            }
        }
        let mut ghost = Element::new("ghost");
        ghost.attributes.insert("id".into(), id.into());
        stamp(&mut ghost);
        root.children
            .insert(insertion.min(root.children.len()), XMLNode::Element(ghost));
        self.dirty = true;
        Ok(())
    }
    pub fn encrypted(&self) -> Result<Vec<u8>> {
        let mut xml = Zeroizing::new(Vec::new());
        write_document(&self.document, &mut *xml, false)?;
        encrypt(&xml, &self.password, self.version)
    }
    #[cfg(debug_assertions)]
    pub fn export_redacted(&self, destination: &Path) -> Result<()> {
        let mut saved = Self::open(&self.path, &self.password)
            .context(tr("Cannot open the saved database for export"))?;
        let destination_exists = match std::fs::symlink_metadata(destination) {
            Ok(metadata) => {
                ensure!(
                    metadata.is_file(),
                    "{}",
                    tr("The export destination must be a regular file, not a symbolic link.")
                );
                let source = std::fs::metadata(&self.path)
                    .context(tr("Cannot inspect the saved database"))?;
                #[cfg(unix)]
                let is_source = {
                    use std::os::unix::fs::MetadataExt;
                    metadata.dev() == source.dev() && metadata.ino() == source.ino()
                };
                #[cfg(not(unix))]
                let is_source = {
                    let _ = source;
                    destination.canonicalize()? == self.path.canonicalize()?
                };
                ensure!(
                    !is_source,
                    "{}",
                    tr("Cannot replace the database with an XML export.")
                );
                true
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
            Err(error) => return Err(error).context(tr("Cannot inspect the export destination")),
        };
        for (index, node) in saved.document.iter_mut().enumerate() {
            let context = if index == saved.root_index {
                ExportContext::Database
            } else {
                ExportContext::Document
            };
            redact_node(node, context);
        }
        indent_export(saved.root_mut(), 0);
        let parent = destination
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let mut temporary = tempfile::Builder::new()
            .prefix(".safeincloud-export-")
            .tempfile_in(parent)
            .context(tr("Cannot create the export file"))?;
        write_document(&saved.document, &mut temporary, true)
            .context(tr("Cannot write the export"))?;
        temporary
            .as_file()
            .sync_all()
            .context(tr("Cannot write the export"))?;
        let result = if destination_exists {
            temporary.persist(destination)
        } else {
            temporary.persist_noclobber(destination)
        };
        result
            .map_err(|error| error.error)
            .context(tr("Cannot write the export"))?;
        Ok(())
    }
    pub fn snapshot_digest(&self) -> [u8; 32] {
        self.snapshot
    }
    /// Restore an encrypted pending-edit recovery image's original disk baseline.
    pub fn restore_pending_baseline(&mut self, snapshot: [u8; 32]) {
        self.snapshot = snapshot;
        self.dirty = true;
    }
    /// Call only after exactly these encrypted bytes have been persisted locally.
    pub fn mark_saved(&mut self, encrypted: &[u8]) {
        self.snapshot = digest(encrypted);
        self.dirty = false;
    }
    pub fn replace_from_encrypted(&mut self, data: &[u8]) -> Result<()> {
        ensure!(
            !self.dirty,
            "{}",
            tr("Unsaved changes; save or discard before reloading")
        );
        let fresh = Self::from_encrypted(&self.path, data, &self.password)?;
        *self = fresh;
        Ok(())
    }
    pub fn validate_encrypted(&self, data: &[u8]) -> Result<()> {
        let _xml = Zeroizing::new(decrypt(data, &self.password)?);
        Ok(())
    }
    pub fn reload_from_disk(&mut self) -> Result<()> {
        self.replace_from_encrypted(&read_bounded(&self.path)?)
    }
    pub fn save(&mut self) -> Result<()> {
        let original = read_bounded(&self.path)?;
        ensure!(
            digest(&original) == self.snapshot,
            "{}",
            tr("Database changed outside this app; reload before saving")
        );
        if !self.dirty {
            return Ok(());
        }
        let encrypted = self.encrypted()?;
        let parent = self
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let filename = self
            .path
            .file_name()
            .ok_or_else(|| anyhow!("{}", tr("Database has no filename")))?
            .to_string_lossy();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let backup = parent.join(format!(
            "{filename}.backup-{nanos}-{:016x}",
            OsRng.next_u64()
        ));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut backup_file = options
            .open(&backup)
            .context(tr("Cannot create encrypted backup"))?;
        backup_file.write_all(&original)?;
        backup_file.sync_all()?;
        self.last_backup = Some(backup);
        let mut temporary = tempfile::Builder::new()
            .prefix(&format!(".{filename}-"))
            .tempfile_in(parent)?;
        temporary.write_all(&encrypted)?;
        temporary.as_file().sync_all()?;
        ensure!(
            digest(&read_bounded(&self.path)?) == self.snapshot,
            "{}",
            tr("Database changed while saving; original preserved")
        );
        temporary.persist(&self.path).map_err(|e| {
            anyhow!(
                "{}",
                tr("Cannot atomically replace database: {error}")
                    .replace("{error}", &e.error.to_string())
            )
        })?;
        File::open(parent)?.sync_all()?;
        self.mark_saved(&encrypted);
        Ok(())
    }
}

fn wipe_element(element: &mut Element) {
    for value in element.attributes.values_mut() {
        value.zeroize();
    }
    for child in &mut element.children {
        wipe_node(child);
    }
}
fn wipe_node(node: &mut XMLNode) {
    match node {
        XMLNode::Element(e) => wipe_element(e),
        XMLNode::Text(s) | XMLNode::CData(s) | XMLNode::Comment(s) => s.zeroize(),
        XMLNode::ProcessingInstruction(s, data) => {
            s.zeroize();
            if let Some(data) = data {
                data.zeroize();
            }
        }
    }
}
fn wipe_document(document: &mut [XMLNode]) {
    for node in document {
        wipe_node(node);
    }
}
impl Drop for Vault {
    fn drop(&mut self) {
        wipe_document(&mut self.document);
    }
}

#[cfg(test)]
#[path = "vault_tests.rs"]
mod tests;
