use nas_models::{message::NasRegistrationRequest, types::UeSecurityCapability};

/// Per-UE NAS (5GMM) state that is not an identity.
///
/// Lives inside `UeContext`, which the per-UE `ContextQueue` already
/// serializes, so no interior locking is needed here.
#[derive(Debug, Default)]
pub struct NasContext {
	/// The Registration Request that started the ongoing registration. Kept
	/// for AMF re-allocation and to answer once the procedure completes.
	pub registration_request: Option<NasRegistrationRequest>,
	/// Security algorithms the UE supports; needed to select NAS algorithms
	/// for the Security Mode Command.
	pub ue_security_capability: Option<UeSecurityCapability>,
}
