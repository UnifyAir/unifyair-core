use nas_models::{message::NasRegistrationRequest, types::UeSecurityCapability};

use super::{retransmission::PendingRetransmission, security::NasSecurityContext};

/// Per-UE NAS (5GMM) state that is not an identity.
///
/// Lives inside `UeContext`, which the per-UE `ContextQueue` already
/// serializes, so no interior locking is needed here.
#[derive(Default)]
pub struct NasContext {
	/// The Registration Request that started the ongoing registration. Kept
	/// for AMF re-allocation and to answer once the procedure completes.
	pub registration_request: Option<NasRegistrationRequest>,
	/// Security algorithms the UE supports; needed to select NAS algorithms
	/// for the Security Mode Command.
	pub ue_security_capability: Option<UeSecurityCapability>,
	/// ngKSI of the most recently started authentication (0..=6).
	pub ngksi: Option<u8>,
	/// The 5G AKA run waiting for the UE's Authentication Response.
	pub pending_authentication: Option<PendingAuthentication>,
	/// K_SEAF from a successful 5G AKA (TS 33.501 §6.1.3.2), input to K_AMF.
	pub kseaf: Option<[u8; 32]>,
	/// Security context in use; once set, downlink NAS is protected and
	/// uplink NAS must be (§4.4.4.3).
	pub security: Option<NasSecurityContext>,
	/// New context announced by the Security Mode Command; taken into use
	/// when a Security Mode Complete verifies with it (§5.4.2.3).
	pub pending_security: Option<NasSecurityContext>,
	/// Downlink message awaiting the UE's answer, with its timer.
	pub retransmission: Option<PendingRetransmission>,
	/// Last id given to a retransmission run.
	pub retransmission_id: u64,
}

// Manual impl so key material never reaches logs.
impl std::fmt::Debug for NasContext {
	fn fmt(
		&self,
		f: &mut std::fmt::Formatter<'_>,
	) -> std::fmt::Result {
		f.debug_struct("NasContext")
			.field("registration_request", &self.registration_request)
			.field("ue_security_capability", &self.ue_security_capability)
			.field("ngksi", &self.ngksi)
			.field("pending_authentication", &self.pending_authentication)
			.field("kseaf", &self.kseaf.as_ref().map(|_| "<redacted>"))
			.field("security", &self.security)
			.field("pending_security", &self.pending_security)
			.field("retransmission", &self.retransmission)
			.finish()
	}
}

/// State of an ongoing 5G AKA between Authentication Request and Response.
#[derive(Debug, Clone)]
pub struct PendingAuthentication {
	pub rand: [u8; 16],
	pub hxres_star: [u8; 16],
	/// AUSF `5g-aka` link used to confirm RES*.
	pub confirmation_link: String,
	/// This vector came from a resynchronization; another synch failure
	/// ends the procedure instead of resynchronizing again.
	pub after_resync: bool,
}
