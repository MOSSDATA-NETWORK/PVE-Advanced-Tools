//! Last limits this adapter wrote, and the values they replaced.
//!
//! The file is replaced by rename on the same directory. A write that has not
//! been confirmed stays in `intent` so a crash retries or adopts the result.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use anyhow::Context;

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub(crate) struct Intent {
    pub value: Option<String>,
}

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub(crate) struct Claim {
    pub original: Option<String>,
    pub confirmed: Option<String>,
    pub intent: Option<Intent>,
}

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub(crate) struct NetRec {
    pub identity: String,
    pub claim: Option<Claim>,
    #[serde(default)]
    pub saw_foreign: bool,
    pub foreign_rate: Option<String>,
}

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub(crate) struct FieldRec {
    pub original: String,
    pub confirmed: String,
    pub intent: Option<String>,
}

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub(crate) struct DiskRec {
    pub identity: String,
    pub fields: BTreeMap<String, FieldRec>,
}

#[derive(Clone, Debug, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub(crate) struct VmRec {
    /// `uuid:` plus smbios1, or `devices:` plus stable NIC and disk ids.
    /// Empty means the record was written before identity was stored.
    #[serde(default)]
    pub identity: String,
    #[serde(default)]
    pub network: BTreeMap<String, NetRec>,
    pub cpu: Option<Claim>,
    #[serde(default)]
    pub disks: BTreeMap<String, DiskRec>,
}

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub(crate) struct Store {
    pub format: u32,
    pub vms: BTreeMap<u32, VmRec>,
}

impl Store {
    pub(crate) fn empty() -> Self {
        Self {
            format: 1,
            vms: BTreeMap::new(),
        }
    }

    pub(crate) fn load(path: &Path) -> anyhow::Result<Self> {
        // `exists` is false for a dangling symlink and for permission errors.
        // Only a confirmed absence is an empty journal.
        match fs::symlink_metadata(path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Self::empty()),
            Err(error) => {
                return Err(error).with_context(|| format!("stat {}", path.display()));
            }
            Ok(meta) if meta.file_type().is_symlink() => {
                anyhow::bail!("refusing symlink {}", path.display());
            }
            Ok(meta) if !meta.file_type().is_file() => {
                anyhow::bail!("{} is not a file", path.display());
            }
            Ok(_) => {}
        }
        let mut file = OpenOptions::new()
            .read(true)
            .custom_flags(O_NOFOLLOW)
            .open(path)
            .with_context(|| format!("read {}", path.display()))?;
        let mut text = String::new();
        file.read_to_string(&mut text)
            .with_context(|| format!("read {}", path.display()))?;
        if text.trim().is_empty() {
            anyhow::bail!("{} is empty", path.display());
        }
        let store: Self =
            serde_json::from_str(&text).with_context(|| format!("parse {}", path.display()))?;
        if store.format != 1 {
            anyhow::bail!("{} has format {}", path.display(), store.format);
        }
        Ok(store)
    }

    pub(crate) fn save(&self, path: &Path) -> anyhow::Result<()> {
        let dir = path.parent().context("state path has no directory")?;
        refuse_symlink(dir)?;
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .context("state file name")?;
        let tmp = dir.join(format!(".{name}.{}.tmp", std::process::id()));
        let bytes = serde_json::to_vec_pretty(self)?;
        let write_tmp = || -> anyhow::Result<()> {
            let mut file = create_private(&tmp)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
            Ok(())
        };
        if let Err(error) = write_tmp() {
            discard_regular(&tmp);
            return Err(error);
        }
        if let Err(error) = refuse_symlink(path) {
            discard_regular(&tmp);
            return Err(error);
        }
        fs::rename(&tmp, path).with_context(|| format!("replace {}", path.display()))?;
        sync_dir(dir);
        Ok(())
    }
}

pub(crate) fn state_path(dir: &Path) -> PathBuf {
    dir.join("qos-enforcement.json")
}

pub(crate) const SERVICE_OFF: &str = "service-off";

pub(crate) fn service_off_path(dir: &Path) -> PathBuf {
    dir.join(SERVICE_OFF)
}

/// Missing marker is absent. Any other I/O failure is an error, not absence.
pub(crate) fn service_blocked(dir: &Path) -> anyhow::Result<bool> {
    let path = service_off_path(dir);
    match fs::symlink_metadata(&path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            anyhow::bail!("refusing symlink {}", path.display())
        }
        Ok(meta) if meta.is_file() => Ok(true),
        Ok(_) => anyhow::bail!("{} is not a service-off file", path.display()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error).with_context(|| format!("stat {}", path.display())),
    }
}

/// Linux `O_NOFOLLOW`: do not open a symlink planted on a temp or state path.
const O_NOFOLLOW: i32 = 0x20000;

pub(crate) fn create_private(path: &Path) -> anyhow::Result<File> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            anyhow::bail!("refusing symlink {}", path.display());
        }
        Ok(meta) if meta.is_file() => {
            fs::remove_file(path).with_context(|| format!("replace {}", path.display()))?;
        }
        Ok(_) => anyhow::bail!("refusing {}", path.display()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(error).with_context(|| format!("stat {}", path.display()));
        }
    }
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(O_NOFOLLOW)
        .open(path)
        .with_context(|| format!("create {}", path.display()))
}

fn refuse_symlink(path: &Path) -> anyhow::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            anyhow::bail!("refusing symlink {}", path.display())
        }
        Ok(_) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("stat {}", path.display())),
    }
}

fn discard_regular(path: &Path) {
    if fs::symlink_metadata(path).is_ok_and(|meta| meta.is_file()) {
        let _ = fs::remove_file(path);
    }
}

fn sync_dir(dir: &Path) {
    const O_DIRECTORY: i32 = 0x10000;
    if let Ok(file) = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_DIRECTORY)
        .open(dir)
    {
        let _ = file.sync_all();
    }
}

pub(crate) fn open_nofollow(path: &Path, create: bool) -> anyhow::Result<File> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            anyhow::bail!("refusing symlink {}", path.display());
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            if !create {
                return Err(error).with_context(|| format!("open {}", path.display()));
            }
        }
        Err(error) => return Err(error).with_context(|| format!("stat {}", path.display())),
    }
    let mut options = OpenOptions::new();
    options.read(true).write(true).custom_flags(O_NOFOLLOW);
    if create {
        options.create(true).mode(0o600);
    }
    options
        .open(path)
        .with_context(|| format!("open {}", path.display()))
}

/// Durable private marker. Replaces any previous marker in the same directory.
pub(crate) fn write_service_off(dir: &Path) -> anyhow::Result<()> {
    match fs::symlink_metadata(dir) {
        Ok(meta) if meta.file_type().is_symlink() => {
            anyhow::bail!("refusing symlink {}", dir.display());
        }
        Ok(meta) if !meta.is_dir() => anyhow::bail!("{} is not a directory", dir.display()),
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).with_context(|| format!("stat {}", dir.display())),
    }
    fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    let path = service_off_path(dir);
    refuse_symlink(&path)?;
    let tmp = dir.join(format!(".service-off.{}.tmp", std::process::id()));
    let bytes = b"service-off\n";
    let write_tmp = || -> anyhow::Result<()> {
        let mut file = create_private(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
        Ok(())
    };
    if let Err(error) = write_tmp() {
        discard_regular(&tmp);
        return Err(error);
    }
    fs::rename(&tmp, &path).with_context(|| format!("replace {}", path.display()))?;
    let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
    sync_dir(dir);
    let meta = fs::symlink_metadata(&path).with_context(|| format!("stat {}", path.display()))?;
    if meta.file_type().is_symlink() {
        anyhow::bail!("refusing symlink {}", path.display());
    }
    if !meta.is_file() || meta.permissions().mode() & 0o077 != 0 {
        anyhow::bail!("{} is not a private file", path.display());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch() -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "qos-enforcement-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&path).unwrap();
        path
    }

    #[test]
    fn round_trip_is_atomic_and_private() {
        let dir = scratch();
        let path = state_path(&dir);
        assert!(Store::load(&path).unwrap().vms.is_empty());
        let mut store = Store::empty();
        store.vms.insert(
            42,
            VmRec {
                identity: "uuid:11111111-2222-3333-4444-555555555555".into(),
                network: BTreeMap::from([(
                    "net0".into(),
                    NetRec {
                        identity: "virtio=AA".into(),
                        claim: Some(Claim {
                            original: Some("125".into()),
                            confirmed: Some("12.50002".into()),
                            intent: None,
                        }),
                        saw_foreign: false,
                        foreign_rate: None,
                    },
                )]),
                cpu: Some(Claim {
                    original: None,
                    confirmed: Some("0.81".into()),
                    intent: Some(Intent {
                        value: Some("0.41".into()),
                    }),
                }),
                disks: BTreeMap::new(),
            },
        );
        store.save(&path).unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o077, 0);
        let loaded = Store::load(&path).unwrap();
        assert_eq!(loaded, store);
        let text = fs::read_to_string(&path).unwrap();
        assert!(!text.contains("PVEAPIToken"));
        fs::write(&path, "{").unwrap();
        assert!(Store::load(&path).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn service_off_is_private_and_io_errors_are_not_absence() {
        let dir = scratch();
        assert!(!service_blocked(&dir).unwrap());
        write_service_off(&dir).unwrap();
        assert!(service_blocked(&dir).unwrap());
        let mode = fs::metadata(service_off_path(&dir))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        let nested = dir.join("nested");
        fs::create_dir(&nested).unwrap();
        fs::create_dir(service_off_path(&nested)).unwrap();
        assert!(service_blocked(&nested).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn symlinks_are_not_treated_as_an_empty_journal() {
        let dir = scratch();
        let dangling = dir.join("missing-target");
        let journal = state_path(&dir);
        std::os::unix::fs::symlink(&dangling, &journal).unwrap();
        let error = Store::load(&journal).unwrap_err().to_string();
        assert!(error.contains("symlink"), "{error}");

        let real = dir.join("real.json");
        fs::write(&real, b"{\"format\":1,\"vms\":{}}").unwrap();
        let linked = dir.join("linked.json");
        std::os::unix::fs::symlink(&real, &linked).unwrap();
        assert!(Store::load(&linked)
            .unwrap_err()
            .to_string()
            .contains("symlink"));
        assert_eq!(fs::read(&real).unwrap(), b"{\"format\":1,\"vms\":{}}");

        let marker_target = dir.join("marker-target");
        fs::write(&marker_target, b"keep").unwrap();
        std::os::unix::fs::symlink(&marker_target, service_off_path(&dir)).unwrap();
        assert!(service_blocked(&dir)
            .unwrap_err()
            .to_string()
            .contains("symlink"));
        assert_eq!(fs::read(&marker_target).unwrap(), b"keep");

        let victim = dir.join("victim");
        fs::write(&victim, b"keep").unwrap();
        let dest = dir.join("journal.json");
        let tmp = dir.join(format!(".journal.json.{}.tmp", std::process::id()));
        std::os::unix::fs::symlink(&victim, &tmp).unwrap();
        let mut store = Store::empty();
        store.vms.insert(
            1,
            VmRec {
                identity: "uuid:x".into(),
                ..VmRec::default()
            },
        );
        assert!(store.save(&dest).is_err());
        assert_eq!(fs::read(&victim).unwrap(), b"keep");
        assert!(open_nofollow(&tmp, true).is_err());
        assert_eq!(fs::read(&victim).unwrap(), b"keep");
        let _ = fs::remove_dir_all(&dir);
    }
}
