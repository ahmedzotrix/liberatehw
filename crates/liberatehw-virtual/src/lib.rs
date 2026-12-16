//! Simulated "proprietary" hardware devices for deterministic black-box
//! testing & instant demos, plus [`SpecTwinRuntime`] — a generic stateful
//! Virtual Hardware Twin (`.hwtwin`) engine driven by any `.hwspec` document.

pub mod chaos;
pub mod devices;
pub mod twin;
pub mod usbip;

use std::time::Duration;

use async_trait::async_trait;
use liberatehw_capture::{CaptureSession, CapturedPacket};
use liberatehw_spec::TransportKind;
use liberatehw_transport::{TransportAdapter, TransportError};
use serde::{Deserialize, Serialize};

pub use chaos::ChaosProfile;
pub use devices::{
    AuraScaleSensor, BreezeNetSmartAc, KryptonPadKeyboard, LuminaGlowLamp, NovaRingSmartSensor,
    VirtualDeviceInfo, VoltPulsePowerMeter, builtin_device_catalog, create_builtin_device,
};
pub use twin::{SpecTwinRuntime, TwinServerHandle, spawn_tcp_twin, spawn_udp_twin};
pub use usbip::spawn_usbip_twin;

/// Interface implemented by every simulated proprietary device and generic virtual twin.
pub trait VirtualDevice: Send + Sync {
    fn id(&self) -> &str;
    fn name(&self) -> &str;
    fn description(&self) -> &str;
    fn transport(&self) -> TransportKind;

    /// Handles a raw host-to-device binary frame and optionally returns an ACK/reply frame.
    fn handle_tx(&mut self, endpoint: &str, payload: &[u8]) -> Option<Vec<u8>>;

    /// Emits any pending device-to-host telemetry frames.
    fn emit_telemetry(&mut self) -> Vec<CapturedPacket> {
        Vec::new()
    }

    /// Returns current internal device register state as JSON for live UI inspection.
    fn state_snapshot(&self) -> serde_json::Value;

    /// Simulates a user stepping through the vendor's closed app while LiberateHW captures traffic.
    fn run_vendor_guided_capture(&mut self) -> CaptureSession;
}

/// Summary descriptor for UI and CLI device pickers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VirtualDeviceMeta {
    pub id: String,
    pub name: String,
    pub description: String,
    pub transport: TransportKind,
    pub protocol_highlights: String,
}

/// Bridges any [`VirtualDevice`] into the async [`TransportAdapter`] trait.
pub struct VirtualBusAdapter<D: VirtualDevice> {
    device: D,
}

impl<D: VirtualDevice> VirtualBusAdapter<D> {
    #[must_use]
    pub fn new(device: D) -> Self {
        Self { device }
    }

    #[must_use]
    pub fn device(&self) -> &D {
        &self.device
    }

    pub fn device_mut(&mut self) -> &mut D {
        &mut self.device
    }
}

#[async_trait]
impl<D: VirtualDevice> TransportAdapter for VirtualBusAdapter<D> {
    fn kind(&self) -> TransportKind {
        self.device.transport()
    }

    fn name(&self) -> &str {
        self.device.name()
    }

    async fn send(
        &mut self,
        endpoint: &str,
        payload: &[u8],
    ) -> Result<Option<Vec<u8>>, TransportError> {
        Ok(self.device.handle_tx(endpoint, payload))
    }

    async fn poll_notifications(
        &mut self,
        _timeout: Duration,
    ) -> Result<Vec<CapturedPacket>, TransportError> {
        Ok(self.device.emit_telemetry())
    }
}

/// Dynamic boxed adapter for registry/server runtime dispatch.
pub struct BoxedVirtualAdapter {
    device: Box<dyn VirtualDevice>,
}

impl BoxedVirtualAdapter {
    #[must_use]
    pub fn new(device: Box<dyn VirtualDevice>) -> Self {
        Self { device }
    }

    #[must_use]
    pub fn device(&self) -> &dyn VirtualDevice {
        self.device.as_ref()
    }

    pub fn device_mut(&mut self) -> &mut dyn VirtualDevice {
        self.device.as_mut()
    }
}

#[async_trait]
impl TransportAdapter for BoxedVirtualAdapter {
    fn kind(&self) -> TransportKind {
        self.device.transport()
    }

    fn name(&self) -> &str {
        self.device.name()
    }

    async fn send(
        &mut self,
        endpoint: &str,
        payload: &[u8],
    ) -> Result<Option<Vec<u8>>, TransportError> {
        Ok(self.device.handle_tx(endpoint, payload))
    }

    async fn poll_notifications(
        &mut self,
        _timeout: Duration,
    ) -> Result<Vec<CapturedPacket>, TransportError> {
        Ok(self.device.emit_telemetry())
    }
}
