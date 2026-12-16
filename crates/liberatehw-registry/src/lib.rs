//! Open community `.hwspec` device catalog loader, validator, search index,
//! and automatic hardware fingerprinter (USB VID/PID, BLE Service UUIDs, name prefixes).

use std::path::{Path, PathBuf};

use liberatehw_spec::{HwSpec, SpecError};
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum RegistryError {
    #[error("I/O error reading registry path '{path}': {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid spec file '{path}': {source}")]
    InvalidSpec {
        path: PathBuf,
        #[source]
        source: SpecError,
    },
}

/// Single validated device spec entry in the registry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RegistryEntry {
    pub spec: HwSpec,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_path: Option<String>,
}

/// Validation report for batch-checking a registry directory (used in CI).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryValidationReport {
    pub total_files: usize,
    pub valid_count: usize,
    pub errors: Vec<String>,
}

/// In-memory searchable index of validated `.hwspec` device definitions.
#[derive(Debug, Clone, Default)]
pub struct Registry {
    entries: Vec<RegistryEntry>,
}

impl Registry {
    #[must_use]
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// Recursively loads and validates every `.hwspec` / `.yaml` / `.yml` file under `root`.
    pub fn load_dir(root: &Path) -> Result<Self, RegistryError> {
        let mut files = Vec::new();
        collect_spec_files(root, &mut files, 0)?;
        files.sort();

        let mut entries = Vec::with_capacity(files.len());
        for path in files {
            let content = std::fs::read_to_string(&path).map_err(|source| RegistryError::Io {
                path: path.clone(),
                source,
            })?;
            let spec = HwSpec::from_yaml_validated(&content).map_err(|source| {
                RegistryError::InvalidSpec {
                    path: path.clone(),
                    source,
                }
            })?;
            entries.push(RegistryEntry {
                spec,
                source_path: Some(path.to_string_lossy().into_owned()),
            });
        }
        Ok(Self { entries })
    }

    /// Validates all spec files in `root` without aborting on the first failure.
    #[must_use]
    pub fn validate_dir(root: &Path) -> RegistryValidationReport {
        if !root.exists() {
            return RegistryValidationReport {
                total_files: 0,
                valid_count: 0,
                errors: vec![format!(
                    "registry directory does not exist: {}",
                    root.display()
                )],
            };
        }
        let mut files = Vec::new();
        if let Err(e) = collect_spec_files(root, &mut files, 0) {
            return RegistryValidationReport {
                total_files: 0,
                valid_count: 0,
                errors: vec![e.to_string()],
            };
        }
        files.sort();
        let mut valid_count = 0usize;
        let mut errors = Vec::new();
        let mut seen_ids = std::collections::HashSet::new();

        for path in &files {
            match std::fs::read_to_string(path) {
                Ok(content) => match HwSpec::from_yaml_validated(&content) {
                    Ok(spec) => {
                        if !seen_ids.insert(spec.device.id.clone()) {
                            errors.push(format!(
                                "{}: duplicate device.id '{}'",
                                path.display(),
                                spec.device.id
                            ));
                        } else {
                            valid_count += 1;
                        }
                    }
                    Err(e) => errors.push(format!("{}: {e}", path.display())),
                },
                Err(e) => errors.push(format!("{}: {e}", path.display())),
            }
        }

        RegistryValidationReport {
            total_files: files.len(),
            valid_count,
            errors,
        }
    }

    pub fn insert(&mut self, entry: RegistryEntry) {
        self.entries.push(entry);
    }

    #[must_use]
    pub fn entries(&self) -> &[RegistryEntry] {
        &self.entries
    }

    #[must_use]
    pub fn get(&self, id: &str) -> Option<&RegistryEntry> {
        self.entries.iter().find(|e| e.spec.device.id == id)
    }

    /// Case-insensitive full-text search across device ID, name, vendor, model, and description.
    #[must_use]
    pub fn search(&self, query: &str) -> Vec<&RegistryEntry> {
        let q = query.trim().to_ascii_lowercase();
        if q.is_empty() {
            return self.entries.iter().collect();
        }
        self.entries
            .iter()
            .filter(|e| {
                let d = &e.spec.device;
                d.id.to_ascii_lowercase().contains(&q)
                    || d.name.to_ascii_lowercase().contains(&q)
                    || d.vendor.to_ascii_lowercase().contains(&q)
                    || d.model.to_ascii_lowercase().contains(&q)
                    || d.description.to_ascii_lowercase().contains(&q)
            })
            .collect()
    }

    /// Matches specs advertising the given USB Vendor ID + Product ID.
    #[must_use]
    pub fn match_usb(&self, vid: u16, pid: u16) -> Vec<&RegistryEntry> {
        self.entries
            .iter()
            .filter(|e| {
                e.spec.device.fingerprint.usb_vid == Some(vid)
                    && e.spec.device.fingerprint.usb_pid == Some(pid)
            })
            .collect()
    }

    /// Matches specs advertising the given BLE GATT Service UUID (case-insensitive).
    #[must_use]
    pub fn match_ble_uuid(&self, uuid: &str) -> Vec<&RegistryEntry> {
        let target = uuid.trim().to_ascii_lowercase();
        self.entries
            .iter()
            .filter(|e| {
                e.spec
                    .device
                    .fingerprint
                    .ble_service_uuids
                    .iter()
                    .any(|u| u.to_ascii_lowercase() == target)
            })
            .collect()
    }
}

const MAX_REGISTRY_DEPTH: usize = 16;

fn collect_spec_files(
    dir: &Path,
    out: &mut Vec<PathBuf>,
    depth: usize,
) -> Result<(), RegistryError> {
    if !dir.exists() || depth > MAX_REGISTRY_DEPTH {
        return Ok(());
    }
    let read_dir = std::fs::read_dir(dir).map_err(|source| RegistryError::Io {
        path: dir.to_path_buf(),
        source,
    })?;

    for item in read_dir {
        let entry = item.map_err(|source| RegistryError::Io {
            path: dir.to_path_buf(),
            source,
        })?;
        let ftype = entry.file_type().map_err(|source| RegistryError::Io {
            path: entry.path(),
            source,
        })?;
        if ftype.is_symlink() {
            continue;
        }
        let path = entry.path();
        if ftype.is_dir() {
            collect_spec_files(&path, out, depth + 1)?;
        } else if ftype.is_file()
            && let Some(ext) = path.extension().and_then(|e| e.to_str())
            && matches!(ext.to_ascii_lowercase().as_str(), "hwspec" | "yaml" | "yml")
        {
            out.push(path);
        }
    }
    Ok(())
}
