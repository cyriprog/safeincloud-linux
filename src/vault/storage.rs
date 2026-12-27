use super::{decrypt, encrypt, xml::write_document, Vault, MAX_FILE};
use crate::services::i18n::tr;
use anyhow::{anyhow, ensure, Context, Result};
use rand::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha256};
use std::{
    fs::{File, OpenOptions},
    io::{Read, Write},
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

pub(super) fn read_bounded(path: &Path) -> Result<Vec<u8>> {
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
pub(super) fn digest(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}
impl Vault {
    pub fn encrypted(&self) -> Result<Vec<u8>> {
        let mut xml = Zeroizing::new(Vec::new());
        write_document(&self.document, &mut *xml, false)?;
        encrypt(&xml, &self.password, self.version)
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
