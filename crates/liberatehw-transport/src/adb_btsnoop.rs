use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde::{Deserialize, Serialize};

use crate::TransportError;

/// Maximum btsnoop file size read from `adb` (64 MiB safety ceiling).
const MAX_BTSNOOP_BYTES: u64 = 64 * 1024 * 1024;

/// Metadata returned when pulling Android `btsnoop_hci.log` via `adb`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdbPullResult {
    pub source_path: String,
    pub saved_to: String,
    pub bytes_written: usize,
}

/// Candidate Android filesystem locations for Bluetooth HCI snoop logs.
const CANDIDATE_PATHS: &[&str] = &[
    "/data/misc/bluetooth/logs/btsnoop_hci.log",
    "/sdcard/btsnoop_hci.log",
    "/sdcard/Android/data/btsnoop_hci.log",
];

fn resolve_adb_binary() -> PathBuf {
    let exe_name = if cfg!(windows) { "adb.exe" } else { "adb" };
    if let Some(paths) = std::env::var_os("PATH") {
        let cwd = std::env::current_dir().ok();
        for dir in std::env::split_paths(&paths) {
            if dir.as_os_str().is_empty() || dir == Path::new(".") {
                continue;
            }
            if cfg!(windows) && cwd.as_ref().is_some_and(|c| c == &dir) {
                continue;
            }
            let cand = dir.join(exe_name);
            if cand.is_file() {
                return cand;
            }
        }
    }
    PathBuf::from(exe_name)
}

/// Pulls `btsnoop_hci.log` from a connected Android device using `adb` with a 64 MiB ceiling.
pub fn pull_android_btsnoop(output_path: &Path) -> Result<AdbPullResult, TransportError> {
    let adb = resolve_adb_binary();

    for &remote in CANDIDATE_PATHS {
        let mut child = Command::new(&adb)
            .args(["exec-out", "cat", remote])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| TransportError::ExternalTool {
                tool: "adb".to_string(),
                message: e.to_string(),
            })?;

        let mut buf = Vec::new();
        if let Some(stdout) = child.stdout.take() {
            let mut limited = stdout.take(MAX_BTSNOOP_BYTES + 1);
            let _ = limited.read_to_end(&mut buf);
        }
        let status = child.wait().map_err(|e| TransportError::ExternalTool {
            tool: "adb".to_string(),
            message: e.to_string(),
        })?;

        if buf.len() as u64 > MAX_BTSNOOP_BYTES {
            return Err(TransportError::Other(format!(
                "Android btsnoop_hci.log exceeds {} MiB safety limit",
                MAX_BTSNOOP_BYTES / (1024 * 1024)
            )));
        }

        if status.success() && buf.starts_with(b"btsnoop\0") {
            std::fs::write(output_path, &buf)?;
            return Ok(AdbPullResult {
                source_path: remote.to_string(),
                saved_to: output_path.to_string_lossy().into_owned(),
                bytes_written: buf.len(),
            });
        }
    }

    Err(TransportError::NotFound(
        "No readable btsnoop_hci.log found via adb. Enable 'Bluetooth HCI snoop log' in Android Developer Options, toggle Bluetooth, capture your vendor app, or export via `adb bugreport`."
            .to_string(),
    ))
}
