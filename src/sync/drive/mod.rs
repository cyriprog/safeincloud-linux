//! Private app-folder discovery and conservative whole-ciphertext Drive sync.
use crate::{
    services::i18n::tr,
    sync::{
        oauth::OAuth,
        storage::{atomic_private, private_dir, read_private, xdg_dir},
    },
    vault::MergeConflict,
};
use anyhow::{anyhow, bail, Result};
use md5::Md5;
use reqwest::{
    blocking::{Client, Response},
    header::IF_MATCH,
    StatusCode,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    io::{Read, Write},
    path::{Path, PathBuf},
    time::Duration,
};

const MAX_FILE: usize = 32 * 1024 * 1024;
const MAX_JSON: usize = 4 * 1024 * 1024;
const DRIVE_ERROR: &str = "Google Drive connection failed. Local changes remain saved.";
const CONFLICT: &str = "The Drive file changed on another device. Local changes are saved; the cloud file was not overwritten.";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Candidate {
    pub id: String,
    pub name: String,
}
#[derive(Clone, Serialize, Deserialize)]
pub struct DriveSessionState {
    pub candidate: Candidate,
    pub etag: Option<String>,
    pub base_digest: String,
}
#[derive(Clone)]
pub struct Drive {
    oauth: OAuth,
    client: Client,
    directory: PathBuf,
    api: String,
    upload: String,
}
#[derive(Clone)]
pub struct DriveSession {
    drive: Drive,
    pub candidate: Candidate,
    pub path: PathBuf,
    pub etag: Option<String>,
    pub base_digest: [u8; 32],
}

pub enum SyncResult {
    Completed(String),
    Conflicts(PendingMerge),
}

pub struct PendingMerge {
    base: Vec<u8>,
    remote: Vec<u8>,
    etag: String,
    local_digest: [u8; 32],
    pub conflicts: Vec<MergeConflict>,
}

#[derive(Serialize, Deserialize)]
struct SyncState {
    id: String,
    etag: Option<String>,
    base_digest: String,
}
#[derive(Deserialize)]
struct Source {
    id: String,
    #[serde(default, alias = "name")]
    path: String,
}
#[derive(Clone)]
struct Metadata {
    etag: String,
    checksum: String,
}

impl Drive {
    pub fn new() -> Result<Self> {
        let directory = xdg_dir("XDG_DATA_HOME", ".local/share")?.join("safeincloud-linux/vaults");
        let oauth = OAuth::new()?;
        Self::with_paths(oauth, directory)
    }
    fn with_paths(oauth: OAuth, directory: PathBuf) -> Result<Self> {
        let client = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(60))
            .build()
            .map_err(|_| anyhow!("{}", tr(DRIVE_ERROR)))?;
        Ok(Self {
            oauth,
            client,
            directory,
            api: "https://www.googleapis.com/drive".into(),
            upload: "https://www.googleapis.com/upload/drive".into(),
        })
    }
    pub fn configured(&self) -> bool {
        self.oauth.configured()
    }
    pub fn data_directory(&self) -> &Path {
        &self.directory
    }
    pub fn connect(&self) -> Result<()> {
        self.oauth.connect()
    }
    pub fn set_client_executable(&self, path: &Path) -> Result<()> {
        self.oauth.set_client_executable(path)
    }
    fn checked_response(response: reqwest::Result<Response>, limit: usize) -> Result<Vec<u8>> {
        let response = response.map_err(|_| anyhow!("{}", tr(DRIVE_ERROR)))?;
        match response.status() {
            StatusCode::PRECONDITION_FAILED => bail!("{}", tr(CONFLICT)),
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => bail!("{}", tr("Google authorization for the private Safe app folder is required. Please reconnect.")),
            status if !status.is_success() => bail!("{}", tr("Google Drive rejected the operation. Local changes remain saved.")),
            _ => {},
        }
        if response.content_length().is_some_and(|n| n > limit as u64) {
            bail!("{}", tr("Google Drive file or response is too large."));
        }
        let mut bytes = Vec::new();
        response
            .take(limit as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| anyhow!("{}", tr(DRIVE_ERROR)))?;
        if bytes.len() > limit {
            bail!("{}", tr("Google Drive file or response is too large."));
        }
        Ok(bytes)
    }
    fn get(
        &self,
        url: &str,
        params: &[(&str, &str)],
        limit: usize,
        etag: Option<&str>,
    ) -> Result<Vec<u8>> {
        let token = self.oauth.access_token()?;
        let mut request = self
            .client
            .get(url)
            .query(params)
            .bearer_auth(token.as_str());
        if let Some(etag) = etag {
            require_etag(etag)?;
            request = request.header(IF_MATCH, etag);
        }
        Self::checked_response(request.send(), limit)
    }
    pub fn discover(&self) -> Result<Vec<Candidate>> {
        let mut results = Vec::new();
        let mut pages = HashSet::new();
        let mut ids = HashSet::new();
        let mut page = String::new();
        loop {
            let mut params = vec![
                ("spaces", "appDataFolder"),
                ("q", "trashed = false"),
                ("fields", "nextPageToken,files(id,name,size)"),
                ("pageSize", "1000"),
            ];
            if !page.is_empty() {
                params.push(("pageToken", page.as_str()));
            }
            let raw = self.get(&format!("{}/v3/files", self.api), &params, MAX_JSON, None)?;
            let response: serde_json::Value = serde_json::from_slice(&raw)
                .map_err(|_| anyhow!("{}", tr("Could not read the Google Drive file list.")))?;
            let rows = response
                .get("files")
                .and_then(|v| v.as_array())
                .ok_or_else(|| anyhow!("{}", tr("Could not read the Google Drive file list.")))?;
            for row in rows {
                let Some(id) = row
                    .get("id")
                    .and_then(|v| v.as_str())
                    .filter(|id| valid_id(id))
                else {
                    continue;
                };
                let Some(name) = row
                    .get("name")
                    .and_then(|v| v.as_str())
                    .filter(|n| n.len() <= 4096)
                else {
                    continue;
                };
                let Some(size) = row
                    .get("size")
                    .and_then(json_u64)
                    .filter(|n| *n <= MAX_FILE as u64)
                else {
                    continue;
                };
                let lower = name.to_lowercase();
                if size >= 2
                    && lower.starts_with("safeincloud")
                    && lower.ends_with(".db")
                    && ids.insert(id.to_owned())
                {
                    results.push(Candidate {
                        id: id.to_owned(),
                        name: name.to_owned(),
                    });
                }
            }
            page = response
                .get("nextPageToken")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_owned();
            if page.is_empty() {
                break;
            }
            if page.len() > 8192
                || !pages.insert(page.clone())
                || pages.len() > 1000
                || results.len() > 100_000
            {
                bail!(
                    "{}",
                    tr("Google Drive returned an invalid or excessive file list.")
                );
            }
        }
        results.sort_by_key(|candidate| candidate.name.to_lowercase());
        Ok(results)
    }
    pub fn preferred(&self, candidates: &[Candidate]) -> Option<Candidate> {
        if let Ok(raw) = read_private(&self.oauth.config_dir.join("source.json"), 128 * 1024) {
            if let Ok(source) = serde_json::from_slice::<Source>(&raw) {
                let matches: Vec<_> = candidates.iter().filter(|c| c.id == source.id).collect();
                if matches.len() == 1 {
                    return Some(matches[0].clone());
                }
            }
        }
        let canonical: Vec<_> = candidates
            .iter()
            .filter(|c| {
                c.name
                    .rsplit('/')
                    .next()
                    .unwrap_or("")
                    .eq_ignore_ascii_case("SafeInCloud.db")
            })
            .collect();
        if canonical.len() == 1 {
            return Some(canonical[0].clone());
        }
        if candidates.len() == 1 {
            return Some(candidates[0].clone());
        }
        None
    }
    fn remember(&self, candidate: &Candidate) -> Result<()> {
        atomic_private(
            &self.oauth.config_dir.join("source.json"),
            &serde_json::to_vec(&serde_json::json!({"id":candidate.id,"path":candidate.name}))?,
        )
    }
    fn stable_path(&self, id: &str) -> PathBuf {
        self.directory.join(format!(
            "vault-{}.db",
            &hex::encode(Sha256::digest(id.as_bytes()))[..24]
        ))
    }
    pub fn cached_session(&self) -> Result<Option<DriveSession>> {
        // Offline startup never contacts Google and preserves an older baseline for pending edits.
        let result = (|| -> Result<DriveSession> {
            let source: Source = serde_json::from_slice(&read_private(
                &self.oauth.config_dir.join("source.json"),
                128 * 1024,
            )?)?;
            if !valid_id(&source.id) {
                bail!("{}", tr("Invalid cached identity."));
            }
            let path = self.stable_path(&source.id);
            let state = read_state(&path, &source.id)?
                .ok_or_else(|| anyhow!("{}", tr("Missing cache baseline.")))?;
            check_encrypted(&read_private(&path, MAX_FILE)?)?;
            self.restore_session(
                path,
                DriveSessionState {
                    candidate: Candidate {
                        id: source.id,
                        name: if source.path.is_empty() {
                            "SafeInCloud.db".into()
                        } else {
                            source.path
                        },
                    },
                    etag: state.etag,
                    base_digest: state.base_digest,
                },
            )
        })();
        Ok(result.ok())
    }
    pub fn restore_session(&self, path: PathBuf, state: DriveSessionState) -> Result<DriveSession> {
        if !valid_id(&state.candidate.id) || path != self.stable_path(&state.candidate.id) {
            bail!("{}", tr("Invalid Drive session identity."));
        }
        let base_digest = decode_digest(&state.base_digest)?;
        if state
            .etag
            .as_deref()
            .is_some_and(|etag| require_etag(etag).is_err())
        {
            bail!("{}", tr("Invalid cached Drive version."));
        }
        Ok(DriveSession {
            drive: self.clone(),
            candidate: state.candidate,
            path,
            etag: state.etag,
            base_digest,
        })
    }
    fn metadata(&self, id: &str) -> Result<Metadata> {
        require_id(id)?;
        let raw = self.get(
            &format!("{}/v2/files/{id}", self.api),
            &[
                ("supportsAllDrives", "true"),
                ("fields", "id,etag,md5Checksum,title,fileSize"),
            ],
            1024 * 1024,
            None,
        )?;
        let value: serde_json::Value = serde_json::from_slice(&raw)
            .map_err(|_| anyhow!("{}", tr("Invalid Google Drive metadata.")))?;
        if value.get("id").and_then(|v| v.as_str()) != Some(id) {
            bail!("{}", tr("Google Drive returned a different file identity."));
        }
        let size = value
            .get("fileSize")
            .and_then(json_u64)
            .ok_or_else(|| anyhow!("{}", tr("Google Drive did not provide a safe file size.")))?;
        if size > MAX_FILE as u64 || size < 2 {
            bail!("{}", tr("Google Drive database size is unsupported."));
        }
        let etag = value
            .get("etag")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                anyhow!(
                    "{}",
                    tr("Google Drive did not provide a safe file version.")
                )
            })?
            .to_owned();
        require_etag(&etag)?;
        let checksum = value
            .get("md5Checksum")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                anyhow!(
                    "{}",
                    tr("Google Drive did not provide a ciphertext checksum.")
                )
            })?
            .to_lowercase();
        if checksum.len() != 32 || !checksum.bytes().all(|b| b.is_ascii_hexdigit()) {
            bail!(
                "{}",
                tr("Google Drive returned an invalid ciphertext checksum.")
            );
        }
        Ok(Metadata { etag, checksum })
    }
    fn download(&self, candidate: &Candidate) -> Result<(Vec<u8>, Metadata)> {
        let before = self.metadata(&candidate.id)?;
        let data = self.get(
            &format!("{}/v3/files/{}", self.api, candidate.id),
            &[("alt", "media")],
            MAX_FILE,
            // Bind the media bytes with the before/after v2 ETag and checksum.
            // ETags from v2 metadata must not be assumed to identify a v3 media representation.
            None,
        )?;
        check_encrypted(&data)?;
        let after = self.metadata(&candidate.id)?;
        if before.etag != after.etag || md5(&data) != after.checksum {
            bail!(
                "{}",
                tr("The Drive file changed during download. Please try again.")
            );
        }
        Ok((data, after))
    }
    pub fn open_candidate(&self, candidate: Candidate) -> Result<DriveSession> {
        require_id(&candidate.id)?;
        private_dir(&self.directory)?;
        let path = self.stable_path(&candidate.id);
        let (data, metadata) = self.download(&candidate)?;
        let previous = read_state(&path, &candidate.id)?;
        let local = match read_private(&path, MAX_FILE) {
            Ok(data) => Some(data),
            Err(_) if !path.try_exists()? => None,
            Err(_) => bail!(
                "{}",
                tr("The existing encrypted cache is unreadable or unsafe. It was not overwritten.")
            ),
        };
        if let Some(local) = local.as_ref() {
            match previous.as_ref() {
                Some(previous) if digest(local) != decode_digest(&previous.base_digest)? => {
                    // A freshly downloaded remote version must never erase offline edits.
                    check_encrypted(local)?;
                    self.remember(&candidate)?;
                    return self.restore_session(path, DriveSessionState { candidate, etag: previous.etag.clone(), base_digest: previous.base_digest.clone() });
                },
                None if local != &data => bail!("{}", tr("A local encrypted copy without a valid sync baseline exists. It was not overwritten.")),
                _ => {},
            }
        }
        if local.as_deref() != Some(&data) {
            if local.is_some() {
                replace_encrypted(&path, &data)?;
            } else {
                atomic_private(&path, &data)?;
            }
        }
        let session = DriveSession {
            drive: self.clone(),
            candidate,
            path,
            etag: Some(metadata.etag),
            base_digest: digest(&data),
        };
        session.persist()?;
        self.remember(&session.candidate)?;
        Ok(session)
    }
    fn upload(&self, id: &str, etag: &str, bytes: &[u8]) -> Result<()> {
        require_id(id)?;
        require_etag(etag)?;
        check_encrypted(bytes)?;
        let token = self.oauth.access_token()?;
        let request = self
            .client
            .put(format!("{}/v2/files/{id}", self.upload))
            .query(&[
                ("uploadType", "media"),
                ("supportsAllDrives", "true"),
                ("newRevision", "true"),
            ])
            .bearer_auth(token.as_str())
            .header(IF_MATCH, etag)
            .header("Content-Type", "application/octet-stream")
            .body(bytes.to_owned());
        Self::checked_response(request.send(), 1024 * 1024)?;
        Ok(())
    }
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 1024
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}
fn require_id(id: &str) -> Result<()> {
    if !valid_id(id) {
        bail!("{}", tr("Invalid Google Drive file ID."));
    }
    Ok(())
}
fn require_etag(etag: &str) -> Result<()> {
    if etag.len() < 2
        || etag.len() > 2048
        || !etag.starts_with('"')
        || !etag.ends_with('"')
        || etag[1..etag.len() - 1]
            .bytes()
            .any(|b| b < 0x21 || b == 0x22 || b == 0x7f)
    {
        bail!(
            "{}",
            tr("Cloud saving requires a strong Drive file version.")
        );
    }
    Ok(())
}
fn check_encrypted(data: &[u8]) -> Result<()> {
    if data.len() > MAX_FILE || !data.starts_with(&[5, 5]) {
        bail!("{}", tr("Not a supported encrypted SafeInCloud database."));
    }
    Ok(())
}
fn digest(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}
fn md5(data: &[u8]) -> String {
    hex::encode(Md5::digest(data))
}
fn decode_digest(value: &str) -> Result<[u8; 32]> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        bail!("{}", tr("Invalid local sync baseline."));
    }
    hex::decode(value)?
        .try_into()
        .map_err(|_| anyhow!("{}", tr("Invalid local sync baseline.")))
}
fn json_u64(value: &serde_json::Value) -> Option<u64> {
    value
        .as_u64()
        .or_else(|| value.as_str().and_then(|v| v.parse().ok()))
}
fn read_state(path: &Path, id: &str) -> Result<Option<SyncState>> {
    let state = path.with_extension("sync.json");
    if !state.try_exists()? {
        return Ok(None);
    }
    let parsed = (|| -> Result<SyncState> {
        let value: SyncState = serde_json::from_slice(&read_private(&state, 128 * 1024)?)?;
        if value.id != id {
            bail!("{}", tr("Mismatched cached identity."));
        }
        decode_digest(&value.base_digest)?;
        if value
            .etag
            .as_deref()
            .is_some_and(|tag| require_etag(tag).is_err())
        {
            bail!("{}", tr("Invalid cached version."));
        }
        Ok(value)
    })();
    // An invalid state is equivalent to no baseline; open_candidate refuses to overwrite a differing local copy.
    Ok(parsed.ok())
}
fn replace_encrypted(path: &Path, bytes: &[u8]) -> Result<()> {
    let old = read_private(path, MAX_FILE)?;
    let parent = path
        .parent()
        .ok_or_else(|| anyhow!("{}", tr("Invalid encrypted cache path.")))?;
    let mut backup = tempfile::Builder::new()
        .prefix("vault-backup-")
        .suffix(".db")
        .tempfile_in(parent)?;
    backup.write_all(&old)?;
    backup.as_file().sync_all()?;
    backup
        .keep()
        .map_err(|_| anyhow!("{}", tr("Could not retain the encrypted backup.")))?;
    atomic_private(path, bytes)
}

mod session;

#[cfg(test)]
mod tests;
