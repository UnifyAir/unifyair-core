use nas_models::types::FiveGmmCause;

use crate::context::GmmState;

/// What the AMF sends back to the UE when a NAS message is not handled
/// successfully.
#[derive(Debug)]
pub enum NasReply {
	/// Answer with a 5GMM STATUS carrying `cause` (TS 24.501 §5.4.7) and
	/// keep the current state.
	Status(FiveGmmCause),
	/// Answer with an already-encoded, message-specific NAS reply (e.g. a
	/// Registration Reject) and move to `next_state`.
	Reply {
		nas_pdu: Vec<u8>,
		next_state: GmmState,
	},
	/// Send nothing and keep the current state.
	Drop,
}

/// Maps a NAS handler error to the reply the UE should receive.
pub trait IntoNasReply {
	fn into_nas_reply(self) -> NasReply;
}
