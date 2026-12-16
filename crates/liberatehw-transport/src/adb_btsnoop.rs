use std::path::Path;
use std::process::Command;

use serde::{Deserialize, Serialize};

use crate::TransportError;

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

/// Pulls `btsnoop_hci.log` from a connected Android device using `adb`.
pub fn pull_android_btsnoop(output_path: &Path) -> Result<AdbPullResult, TransportError> {
    for &remote in CANDIDATE_PATHS {
        let output = Command::new("adb")
            .args(["exec-out", "cat", remote])
            .output()
            .map_err(|e| TransportError::ExternalTool {
                tool: "adb".to_string(),
                message: e.to_string(),
            })?;

        if output.status.success() && output.stdout.starts_with(b"btsnoop\0") {
            std::fs::write(output_path, &output.stdout)?;
            return Ok(AdbPullResult {
                source_path: remote.to_string(),
                saved_to: output_path.to_string_lossy().into_owned(),
                bytes_written: output.stdout.len(),
            });
        }
    }

    Err(TransportError::NotFound(
        "No readable btsnoop_hci.log found via adb. Enable 'Bluetooth HCI snoop log' in Android Developer Options, toggle Bluetooth, capture your vendor app, or export via `adb bugreport`."
            .to_string(),
    ))
}
