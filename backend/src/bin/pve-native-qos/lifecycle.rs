//! Service-off marker and the cross-process lock around enforcement writes.
//!
//! `--restore-limits` creates the marker, then waits for this lock. The daemon
//! holds the same lock for each reconciliation and will not apply caps while
//! the marker exists. A start action outside this binary removes the marker.

use std::fs::{self, File};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{bail, Context, Result};

use crate::enforcement;

pub const WRITER_LOCK: &str = "enforcement.lock";

pub fn arm_service_off(dir: &Path) -> Result<()> {
    enforcement::store::write_service_off(dir)
}

pub fn journal_has_owned(dir: &Path) -> Result<bool> {
    let saved = enforcement::store::Store::load(&enforcement::store::state_path(dir))?;
    Ok(enforcement::has_owned(&saved))
}

fn open_writer_lock(dir: &Path) -> Result<File> {
    match fs::symlink_metadata(dir) {
        Ok(meta) if meta.file_type().is_symlink() => bail!("refusing symlink {}", dir.display()),
        Ok(meta) if !meta.is_dir() => bail!("{} is not a directory", dir.display()),
        Ok(_) => {}
        Err(error) => return Err(error).with_context(|| format!("stat {}", dir.display())),
    }
    let path = dir.join(WRITER_LOCK);
    enforcement::store::open_nofollow(&path, true)
}

pub fn lock_writers_blocking(dir: &Path) -> Result<File> {
    let path = dir.join(WRITER_LOCK);
    let file = open_writer_lock(dir)?;
    file.lock()
        .with_context(|| format!("lock {}", path.display()))?;
    Ok(file)
}

pub async fn lock_writers(dir: &Path) -> Result<File> {
    let dir = dir.to_path_buf();
    tokio::task::spawn_blocking(move || lock_writers_blocking(&dir)).await?
}

/// Wait until the writer lock is free, or until `stop` is set.
pub async fn lock_writers_cancellable(dir: &Path, stop: &AtomicBool) -> Result<File> {
    let path = dir.join(WRITER_LOCK);
    let file = open_writer_lock(dir)?;
    loop {
        if stop.load(Ordering::Relaxed) {
            bail!("restore interrupted");
        }
        match file.try_lock() {
            Ok(()) => return Ok(file),
            Err(std::fs::TryLockError::WouldBlock) => {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            Err(std::fs::TryLockError::Error(error)) => {
                return Err(error).with_context(|| format!("lock {}", path.display()));
            }
        }
    }
}

#[cfg(test)]
pub(crate) fn scratch(label: &str) -> std::path::PathBuf {
    use std::sync::atomic::AtomicU64;
    static N: AtomicU64 = AtomicU64::new(0);
    let n = N.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path = std::env::temp_dir().join(format!(
        "pve-qos-restore-{label}-{}-{nanos}-{n}",
        std::process::id()
    ));
    fs::create_dir_all(&path).unwrap();
    path
}
