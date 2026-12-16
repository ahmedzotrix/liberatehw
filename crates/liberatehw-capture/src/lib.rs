//! Unified hardware capture session model (`.hwcap`), binary parsers for
//! `USBPcap`/`usbmon`, Android `btsnoop_hci.log`, and `JSONL`, plus Shannon
//! entropy encryption detection.

pub mod btsnoop;
pub mod entropy;
pub mod jsonl;
pub mod logic_csv;
pub mod pcap_usb;
pub mod pcapng;
pub mod session;

pub use btsnoop::parse_btsnoop_hci;
pub use entropy::{EntropyReport, analyze_entropy};
pub use jsonl::parse_jsonl;
pub use logic_csv::parse_logic_csv;
pub use pcap_usb::parse_pcap;
pub use pcapng::parse_pcapng;
pub use session::{
    ActionLabel, ActionValue, CaptureError, CaptureSession, CapturedPacket, Direction,
};
