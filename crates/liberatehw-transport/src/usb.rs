use std::time::Duration;

use async_trait::async_trait;
use liberatehw_capture::{CapturedPacket, Direction};
use liberatehw_spec::TransportKind;
use serde::{Deserialize, Serialize};

use crate::{TransportAdapter, TransportError};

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

/// Live pure-Rust USB HID / Vendor transport adapter powered by `nusb`.
pub struct UsbAdapter {
    label: String,
    interface: nusb::Interface,
    out_ep: u8,
    in_ep: Option<u8>,
    rx_timeout: Duration,
    seq: usize,
}

impl UsbAdapter {
    /// Opens a physical USB device by `vendor_id:product_id`, claims `interface_number`,
    /// and selects OUT / optional IN interrupt/bulk endpoints.
    pub fn open(
        vendor_id: u16,
        product_id: u16,
        interface_number: u8,
        out_ep: u8,
        in_ep: Option<u8>,
        rx_timeout: Duration,
    ) -> Result<Self, TransportError> {
        let info = nusb::list_devices()
            .map_err(|e| TransportError::Other(e.to_string()))?
            .find(|d| d.vendor_id() == vendor_id && d.product_id() == product_id)
            .ok_or_else(|| {
                TransportError::NotFound(format!("USB device {vendor_id:04X}:{product_id:04X}"))
            })?;

        let dev = info
            .open()
            .map_err(|e| TransportError::Other(format!("failed to open USB device: {e}")))?;
        let interface = dev.claim_interface(interface_number).map_err(|e| {
            TransportError::Other(format!(
                "failed to claim USB interface {interface_number}: {e}"
            ))
        })?;

        Ok(Self {
            label: format!("usb://{vendor_id:04X}:{product_id:04X}/if{interface_number}"),
            interface,
            out_ep,
            in_ep,
            rx_timeout,
            seq: 0,
        })
    }
}

#[async_trait]
impl TransportAdapter for UsbAdapter {
    fn kind(&self) -> TransportKind {
        TransportKind::UsbHid
    }

    fn name(&self) -> &str {
        &self.label
    }

    async fn send(
        &mut self,
        _endpoint: &str,
        payload: &[u8],
    ) -> Result<Option<Vec<u8>>, TransportError> {
        let out_res = self
            .interface
            .interrupt_out(self.out_ep, payload.to_vec())
            .await;
        if let Err(e) = out_res.status {
            return Err(TransportError::Other(format!(
                "USB OUT transfer failed: {e}"
            )));
        }

        if let Some(in_ep) = self.in_ep {
            let fut = self
                .interface
                .interrupt_in(in_ep, nusb::transfer::RequestBuffer::new(64));
            if let Ok(completion) = tokio::time::timeout(self.rx_timeout, fut).await
                && completion.status.is_ok()
                && !completion.data.is_empty()
            {
                return Ok(Some(completion.data));
            }
        }
        Ok(None)
    }

    async fn poll_notifications(
        &mut self,
        timeout: Duration,
    ) -> Result<Vec<CapturedPacket>, TransportError> {
        let Some(in_ep) = self.in_ep else {
            return Ok(Vec::new());
        };
        let fut = self
            .interface
            .interrupt_in(in_ep, nusb::transfer::RequestBuffer::new(64));
        if let Ok(completion) = tokio::time::timeout(timeout, fut).await
            && completion.status.is_ok()
            && !completion.data.is_empty()
        {
            let seq = self.seq;
            self.seq += 1;
            return Ok(vec![CapturedPacket {
                seq,
                timestamp_us: 0,
                direction: Direction::DeviceToHost,
                endpoint: format!("usb:ep0x{in_ep:02x}"),
                payload: completion.data,
                action: None,
            }]);
        }
        Ok(Vec::new())
    }
}
