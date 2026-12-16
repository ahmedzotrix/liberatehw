use serde::{Deserialize, Serialize};

use crate::TransportError;

/// Summary of a connected physical USB device discovered via pure-Rust `nusb`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsbDeviceSummary {
    pub vendor_id: u16,
    pub product_id: u16,
    pub manufacturer: Option<String>,
    pub product: Option<String>,
    pub serial_number: Option<String>,
    pub class_code: u8,
}

/// Enumerates connected USB devices on Windows, Linux, and macOS without C/libusb dependencies.
pub fn list_usb_devices() -> Result<Vec<UsbDeviceSummary>, TransportError> {
    let devices = nusb::list_devices().map_err(|e| TransportError::Other(e.to_string()))?;
    let mut out = Vec::new();
    for dev in devices {
        out.push(UsbDeviceSummary {
            vendor_id: dev.vendor_id(),
            product_id: dev.product_id(),
            manufacturer: dev.manufacturer_string().map(ToOwned::to_owned),
            product: dev.product_string().map(ToOwned::to_owned),
            serial_number: dev.serial_number().map(ToOwned::to_owned),
            class_code: dev.class(),
        });
    }
    Ok(out)
}
