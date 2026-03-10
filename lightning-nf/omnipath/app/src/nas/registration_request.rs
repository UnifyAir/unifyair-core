//! Registration Request handling (TS 24.501 §5.5.1.2).

use std::num::NonZeroU32;

use nas_models::{
	TlvError,
	message::NasRegistrationRequest,
	types::{FiveGmmCause, GmmCauseValue, MobileIdentity, RegistrationType},
};
use non_empty_string::NonEmptyString;
use thiserror::Error;
use tracing::{error, info, warn};

use super::{
	InvalidStateTransition,
	NasMessageHandle,
	codec::encode_registration_reject,
	error::{IntoNasReply, NasReply},
	interface::TransitionResult,
};
use crate::context::{GmmState, UeContext};

#[derive(Debug, Error)]
pub enum RegistrationRequestError {
	#[error(transparent)]
	InvalidState(#[from] InvalidStateTransition<NasRegistrationRequest>),

	#[error(transparent)]
	Tlv(#[from] TlvError),

	#[error("Registration rejected: {reason}")]
	Rejected {
		cause: FiveGmmCause,
		reason: &'static str,
	},
}

impl RegistrationRequestError {
	fn reject(
		cause: FiveGmmCause,
		reason: &'static str,
	) -> Self {
		Self::Rejected { cause, reason }
	}
}

impl IntoNasReply for RegistrationRequestError {
	fn into_nas_reply(self) -> NasReply {
		match self {
			// §7.4: message not compatible with the protocol state.
			Self::InvalidState(_) => {
				NasReply::Status(FiveGmmCause::message_type_not_compatible_with_protocol_state())
			}
			Self::Tlv(_) => NasReply::Status(FiveGmmCause::semantically_incorrect_message()),
			Self::Rejected { cause, .. } => match encode_registration_reject(cause) {
				Ok(nas_pdu) => NasReply::Reply {
					nas_pdu,
					next_state: GmmState::Deregistered,
				},
				Err(err) => {
					error!(diagnostic = "Failed to encode Registration Reject", error = ?err);
					NasReply::Drop
				}
			},
		}
	}
}

impl NasMessageHandle<NasRegistrationRequest> for UeContext {
	type Error = RegistrationRequestError;

	async fn state_transition_deregistered(
		&mut self,
		req: NasRegistrationRequest,
	) -> TransitionResult<Self::Error> {
		self.start_registration(req)
	}

	/// A Registration Request while one is already in progress (e.g. the UE
	/// retransmitted on T3510 expiry) restarts the procedure (§5.5.1.2.8).
	async fn state_transition_registration_initiated(
		&mut self,
		req: NasRegistrationRequest,
	) -> TransitionResult<Self::Error> {
		info!(
			ran_ue_ngap_id = self.ran_ue_ngap_id.0,
			diagnostic = "Registration Request during ongoing registration, restarting"
		);
		self.start_registration(req)
	}
}

impl UeContext {
	fn start_registration(
		&mut self,
		req: NasRegistrationRequest,
	) -> TransitionResult<RegistrationRequestError> {
		match req.nas_5gs_registration_type.get_registration_type() {
			RegistrationType::InitialRegistration => (),
			// The AMF holds no context for this UE, so it cannot be identified
			// from an update (§5.5.1.3.5, cause #9).
			RegistrationType::MobilityRegistrationUpdating
			| RegistrationType::PeriodicRegistrationUpdating => {
				return Err(RegistrationRequestError::reject(
					FiveGmmCause::new(GmmCauseValue::UeIdentityCannotBeDerivedByNetwork),
					"registration update for a UE without context",
				));
			}
			RegistrationType::EmergencyRegistration
			| RegistrationType::SnpnOnboardingRegistration
			| RegistrationType::DisasterRoamingMobilityRegistrationUpdating
			| RegistrationType::DisasterRoamingInitialRegistration => {
				return Err(RegistrationRequestError::reject(
					FiveGmmCause::protocol_error_unspecified(),
					"unsupported registration type",
				));
			}
		}

		// The UE must include its security capability in an initial
		// registration (§5.5.1.2.2); without it no NAS security can be set up.
		let Some(ue_security_capability) = req.nas_ue_security_capability.clone() else {
			return Err(RegistrationRequestError::reject(
				FiveGmmCause::protocol_error_unspecified(),
				"missing UE security capability",
			));
		};

		self.store_mobile_identity(&req);
		self.nas.ue_security_capability = Some(ue_security_capability);
		// Kept for AMF re-allocation and for the Registration Accept.
		self.nas.registration_request = Some(req);

		// TODO: start authentication (AUSF Nausf_UEAuthentication) and send
		// the Authentication Request, moving to Unauthenticated.
		Ok((GmmState::RegistrationInitiated, None))
	}

	fn store_mobile_identity(
		&mut self,
		req: &NasRegistrationRequest,
	) {
		match req.nas_5gs_mobile_identity.get_mobile_identity() {
			MobileIdentity::Suci(suci) => {
				self.suci = NonEmptyString::new(suci.to_string()).ok();
			}
			MobileIdentity::FiveGGuti(guti) => {
				// TODO: resolve the GUTI to a known UE, or run the Identity
				// procedure to obtain the SUCI.
				self.guti = NonEmptyString::new(guti.get_guti_string()).ok();
			}
			MobileIdentity::FiveGSTmsi(tmsi) => {
				self.tmsi = NonZeroU32::new(tmsi.get_5g_tmsi());
			}
			MobileIdentity::Imei(pei) | MobileIdentity::Imeisv(pei) => {
				self.pei = NonEmptyString::new(pei.to_string()).ok();
			}
			MobileIdentity::MacAddress(mac) => {
				self.mac_addr = NonEmptyString::new(mac.to_string()).ok();
			}
			MobileIdentity::NoIdentity(_) | MobileIdentity::Eui64(_) => {
				// TODO: run the Identity procedure (§5.4.3) to obtain the SUCI.
				warn!(
					ran_ue_ngap_id = self.ran_ue_ngap_id.0,
					diagnostic = "Registration Request without a usable mobile identity"
				);
			}
		}
	}
}
