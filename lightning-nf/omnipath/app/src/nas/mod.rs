//! NAS 5GMM handling.
//!
//! [`UeContext::handle_nas`](crate::context::UeContext::handle_nas) decodes an
//! uplink NAS PDU and dispatches it to the [`NasMessageHandle`] impl for that
//! message type, which handles it according to the UE's current GMM state.

mod authentication;
mod codec;
mod dispatch;
mod error;
mod identity;
mod interface;
pub mod nas_context;
mod registration_accept;
mod registration_request;
mod retransmission;
mod security;
mod security_mode;
mod subscription;

pub use codec::{SNssai, SubscribedNssai};
pub use error::{IntoNasReply, NasReply};
pub use interface::{InvalidStateTransition, NasMessageHandle};
pub use nas_context::NasContext;
