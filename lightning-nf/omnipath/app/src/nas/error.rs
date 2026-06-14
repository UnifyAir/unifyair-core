use nas_models::types::FiveGmmCause;
use tracing::error;

use super::codec::encode_registration_reject;
use crate::context::GmmState;

/// What the AMF sends back to the UE when a NAS message is not handled
/// successfully.
#[derive(Debug)]
pub enum NasReply {
	/// Answer with a 5GMM STATUS carrying `cause` (TS 24.501 §5.4.7) and
	/// keep the current state.
	Status(FiveGmmCause),
	/// Answer with an already-encoded, message-specific NAS reply (e.g. a
	/// Registration Reject) and move to `next_state`. With
	/// `release_connection`, the NAS signalling connection is released
	/// afterwards (N2 UE Context Release).
	Reply {
		nas_pdu: Vec<u8>,
		next_state: GmmState,
		release_connection: bool,
	},
	/// Send nothing, move to `next_state` and release the NAS signalling
	/// connection (e.g. the UE rejected the Security Mode Command).
	Release { next_state: GmmState },
	/// Send nothing and keep the current state.
	Drop,
}

impl NasReply {
	/// Registration Reject with `cause`, then release of the NAS signalling
	/// connection (TS 24.501 §5.5.1.2.5).
	pub fn registration_reject(cause: FiveGmmCause) -> Self {
		match encode_registration_reject(cause) {
			Ok(nas_pdu) => NasReply::Reply {
				nas_pdu,
				next_state: GmmState::Deregistered,
				release_connection: true,
			},
			Err(err) => {
				error!(diagnostic = "Failed to encode Registration Reject", error = ?err);
				NasReply::Drop
			}
		}
	}
}

/// Maps a NAS handler error to the reply the UE should receive.
pub trait IntoNasReply {
	fn into_nas_reply(self) -> NasReply;
}
