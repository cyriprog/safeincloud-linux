use super::{
    check_encrypted, digest, md5, replace_encrypted, require_etag, DriveSession, DriveSessionState,
    PendingMerge, SyncResult, SyncState, MAX_FILE,
};
use crate::{
    services::i18n::tr,
    sync::storage::{atomic_private, read_private},
    vault::{MergeChoice, MergeOutcome, Vault},
};
use anyhow::{anyhow, bail, Result};
use std::{collections::HashMap, fs, io::Write};

impl DriveSession {
    pub fn state(&self) -> DriveSessionState {
        DriveSessionState {
            candidate: self.candidate.clone(),
            etag: self.etag.clone(),
            base_digest: hex::encode(self.base_digest),
        }
    }
    pub(super) fn persist(&self) -> Result<()> {
        atomic_private(
            &self.path.with_extension("sync.json"),
            &serde_json::to_vec(&SyncState {
                id: self.candidate.id.clone(),
                etag: self.etag.clone(),
                base_digest: hex::encode(self.base_digest),
            })?,
        )
    }
    pub fn sync(&mut self, vault: &mut Vault) -> Result<SyncResult> {
        // Save first: any network error, denied write or concurrent remote edit leaves ciphertext recoverable.
        vault.save()?;
        let local = read_private(&self.path, MAX_FILE)
            .map_err(|_| anyhow!("{}", tr("Could not read the local encrypted database.")))?;
        check_encrypted(&local)?;
        let latest = self.drive.metadata(&self.candidate.id)?;
        if Some(latest.etag.as_str()) != self.etag.as_deref() {
            if latest.checksum == md5(&local) {
                // Recover from termination after successful upload but before baseline commit.
                self.etag = Some(latest.etag);
                self.base_digest = digest(&local);
                self.persist()?;
                return Ok(SyncResult::Completed(tr(
                    "Drive version confirmed. Encrypted copies agree.",
                )));
            }
            if digest(&local) != self.base_digest {
                let base = self.find_encrypted_baseline()?;
                let (remote, metadata) = self.drive.download(&self.candidate)?;
                let outcome = vault.merge_versions(&base, &remote, &HashMap::new())?;
                return match outcome {
                    MergeOutcome::Merged(merged) => {
                        self.save_and_upload_merge(vault, merged, &remote, &metadata.etag)
                    }
                    MergeOutcome::Conflicts(conflicts) => Ok(SyncResult::Conflicts(PendingMerge {
                        base,
                        remote,
                        etag: metadata.etag,
                        local_digest: digest(&local),
                        conflicts,
                    })),
                };
            }
            let (fresh, metadata) = self.drive.download(&self.candidate)?;
            vault.validate_encrypted(&fresh)?;
            if digest(&read_private(&self.path, MAX_FILE)?) != digest(&local) {
                bail!("{}", tr("The local encrypted database changed during synchronization. It was not overwritten."));
            }
            replace_encrypted(&self.path, &fresh)?;
            vault.replace_from_encrypted(&fresh)?;
            self.etag = Some(metadata.etag);
            self.base_digest = digest(&fresh);
            self.persist()?;
            return Ok(SyncResult::Completed(tr(
                "Newer Drive version loaded. The previous encrypted copy remains as a backup.",
            )));
        }
        if digest(&local) == self.base_digest {
            return Ok(SyncResult::Completed(tr(
                "No local changes. Drive version is unchanged.",
            )));
        }
        let etag = self
            .etag
            .clone()
            .ok_or_else(|| anyhow!("{}", tr("Cloud saving requires a safe Drive file version.")))?;
        require_etag(&etag)?;
        self.upload_local(&local, &etag)?;
        Ok(SyncResult::Completed(tr(
            "Encrypted database synchronized with Google Drive.",
        )))
    }

    fn find_encrypted_baseline(&self) -> Result<Vec<u8>> {
        let parent = self
            .path
            .parent()
            .ok_or_else(|| anyhow!("{}", tr("Invalid encrypted cache path.")))?;
        let filename = self
            .path
            .file_name()
            .ok_or_else(|| anyhow!("{}", tr("Invalid encrypted cache path.")))?
            .to_string_lossy();
        let prefix = format!("{filename}.backup-");
        for entry in fs::read_dir(parent)? {
            let entry = entry?;
            if !entry.file_name().to_string_lossy().starts_with(&prefix) {
                continue;
            }
            let bytes = read_private(&entry.path(), MAX_FILE)?;
            if digest(&bytes) == self.base_digest {
                return Ok(bytes);
            }
        }
        bail!(
            "{}",
            tr("The encrypted common baseline is unavailable. Neither version was overwritten.")
        )
    }

    pub fn resolve_merge(
        &mut self,
        vault: &mut Vault,
        pending: PendingMerge,
        choices: &HashMap<String, MergeChoice>,
    ) -> Result<SyncResult> {
        let local = read_private(&self.path, MAX_FILE)?;
        if digest(&local) != pending.local_digest
            || self.drive.metadata(&self.candidate.id)?.etag != pending.etag
        {
            bail!(
                "{}",
                tr("The database changed during conflict resolution. Synchronize again.")
            );
        }
        match vault.merge_versions(&pending.base, &pending.remote, choices)? {
            MergeOutcome::Merged(merged) => {
                self.save_and_upload_merge(vault, merged, &pending.remote, &pending.etag)
            }
            MergeOutcome::Conflicts(_) => bail!("{}", tr("Resolve every conflict before saving.")),
        }
    }

    fn save_and_upload_merge(
        &mut self,
        vault: &mut Vault,
        mut merged: Vault,
        remote: &[u8],
        remote_etag: &str,
    ) -> Result<SyncResult> {
        let parent = self
            .path
            .parent()
            .ok_or_else(|| anyhow!("{}", tr("Invalid encrypted cache path.")))?;
        let mut backup = tempfile::Builder::new()
            .prefix("merge-remote-")
            .suffix(".db")
            .tempfile_in(parent)?;
        backup.write_all(remote)?;
        backup.as_file().sync_all()?;
        backup
            .keep()
            .map_err(|_| anyhow!("{}", tr("Could not retain the encrypted backup.")))?;
        fs::File::open(parent)?.sync_all()?;
        merged.save()?;
        *vault = merged;
        let local = read_private(&self.path, MAX_FILE)?;
        if digest(&local) != vault.snapshot_digest() {
            bail!("{}", tr("The local encrypted database changed during synchronization. It was not overwritten."));
        }
        self.upload_local(&local, remote_etag)?;
        Ok(SyncResult::Completed(tr(
            "Changes merged and synchronized with Google Drive.",
        )))
    }

    fn upload_local(&mut self, local: &[u8], etag: &str) -> Result<()> {
        require_etag(etag)?;
        // Persist a separate recovery copy before the conditional network mutation.
        let mut pending = tempfile::Builder::new()
            .prefix("pending-upload-")
            .suffix(".db")
            .tempfile_in(
                self.path
                    .parent()
                    .ok_or_else(|| anyhow!("{}", tr("Invalid cache directory.")))?,
            )?;
        pending.write_all(local)?;
        pending.as_file().sync_all()?;
        let (_file, recovery_path) = pending.keep().map_err(|_| {
            anyhow!(
                "{}",
                tr("Could not preserve encrypted upload recovery copy.")
            )
        })?;
        self.drive.upload(&self.candidate.id, etag, local)?;
        let confirmed = self.drive.metadata(&self.candidate.id)?;
        if confirmed.checksum != md5(local) {
            bail!("{}", tr("The uploaded Drive version could not be confirmed. The encrypted recovery copy remains saved."));
        }
        self.etag = Some(confirmed.etag);
        self.base_digest = digest(local);
        self.persist()?;
        fs::remove_file(recovery_path)?;
        Ok(())
    }
}
