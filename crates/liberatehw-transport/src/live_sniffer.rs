use std::path::Path;
use std::process::Command;

use serde::{Deserialize, Serialize};

/// Live capture tooling capabilities detected on the current host machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostCaptureCapabilities {
    pub usbpcap_available: bool,
    pub usbmon_available: bool,
    pub adb_available: bool,
    pub os: String,
}

/// Probes available native hardware packet-capture tools on the host OS without blocking.
#[must_use]
pub fn detect_capture_capabilities() -> HostCaptureCapabilities {
    let usbpcap_available = cfg!(windows)
        && (Path::new(r"C:\Program Files\USBPcap\USBPcapCMD.exe").is_file()
            || Path::new(r"C:\Program Files (x86)\USBPcap\USBPcapCMD.exe").is_file());

    let usbmon_available = cfg!(target_os = "linux") && Path::new("/dev/usbmon0").exists();

    let adb_available = Command::new(if cfg!(windows) { "adb.exe" } else { "adb" })
        .arg("version")
        .output()
        .is_ok_and(|o| o.status.success());

    HostCaptureCapabilities {
        usbpcap_available,
        usbmon_available,
        adb_available,
        os: std::env::consts::OS.to_string(),
    }
}
