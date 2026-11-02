//! Clients the AMF uses to reach other network functions.

pub mod ausf;
pub mod udm;

pub use ausf::{AusfClient, AusfError};
pub use udm::{UdmClient, UdmError};
