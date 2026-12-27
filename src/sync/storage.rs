use crate::services::i18n::tr;
use anyhow::{anyhow, bail, Result};
use std::{
    env,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

pub(crate) fn xdg_dir(var: &str, fallback: &str) -> Result<PathBuf> {
    if let Some(path) = env::var_os(var).filter(|p| !p.is_empty()) {
        let path = PathBuf::from(path);
        if path.is_absolute() {
            return Ok(path);
        }
    }
    let home =
        env::var_os("HOME").ok_or_else(|| anyhow!("{}", tr("Home directory is unavailable.")))?;
    Ok(PathBuf::from(home).join(fallback))
}

pub(crate) fn private_dir(path: &Path) -> Result<()> {
    fs::create_dir_all(path)
        .map_err(|_| anyhow!("{}", tr("Could not create private application directory.")))?;
    let info = fs::symlink_metadata(path)
        .map_err(|_| anyhow!("{}", tr("Unsafe application directory.")))?;
    if !info.is_dir() || info.uid() != unsafe { libc::geteuid() } {
        bail!("{}", tr("Unsafe application directory."));
    }
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
        .map_err(|_| anyhow!("{}", tr("Could not protect application directory.")))?;
    Ok(())
}

pub(crate) fn read_private(path: &Path, max: usize) -> Result<Vec<u8>> {
    read_owned(path, max, true)
}

pub(super) fn read_owned(path: &Path, max: usize, private: bool) -> Result<Vec<u8>> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    let info = file.metadata()?;
    if !info.is_file()
        || info.uid() != unsafe { libc::geteuid() }
        || info.mode() & (if private { 0o077 } else { 0o022 }) != 0
        || info.len() > max as u64
    {
        bail!("{}", tr("Unsafe private file."));
    }
    let mut bytes = Vec::new();
    (&mut file).take(max as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > max {
        bail!("{}", tr("Private file too large."));
    }
    Ok(bytes)
}

pub(crate) fn atomic_private(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| anyhow!("{}", tr("Invalid local storage path.")))?;
    private_dir(parent)?;
    let mut temp = tempfile::NamedTempFile::new_in(parent)?;
    temp.as_file()
        .set_permissions(fs::Permissions::from_mode(0o600))?;
    temp.write_all(bytes)?;
    temp.as_file().sync_all()?;
    temp.persist(path)
        .map_err(|_| anyhow!("{}", tr("Could not persist private application data.")))?;
    File::open(parent)?.sync_all()?;
    Ok(())
}
