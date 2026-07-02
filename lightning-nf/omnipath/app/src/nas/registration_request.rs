//! Registration Request handling (TS 24.501 §5.5.1.2).

use std::num::NonZeroU32;

use nas_models::{
	TlvError,
	message::NasRegistrationRequest,
	types::{FiveGmmCause, GmmCauseValue, MobileIdentity, RegistrationType},
};
use non_empty_string::NonEmptyString;
use thiserror::Error;
use tracing::{info, warn};

use super::{
	InvalidStateTransition,
	NasMessageHandle,
	authentication::AuthenticationAbort,
	error::{IntoNasReply, NasReply},
	identity::suci_to_sbi_string,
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

	#[error("Authentication could not start: {0}")]
	Authentication(#[from] AuthenticationAbort),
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
			Self::Rejected { cause, .. } => NasReply::registration_reject(cause),
			Self::Authentication(abort) => abort.registration_reject_reply(),
		}
	}
}

impl NasMessageHandle<NasRegistrationRequest> for UeContext {
	type Error = RegistrationRequestError;

	async fn state_transition_deregistered(
		&mut self,
		req: NasRegistrationRequest,
	) -> TransitionResult<Self::Error> {
		self.start_registration(req).await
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
		self.start_registration(req).await
	}

	/// A new Registration Request while authenticating abandons the pending
	/// 5G AKA and restarts registration (§5.4.1.3.7 item f).
	async fn state_transition_unauthenticated(
		&mut self,
		req: NasRegistrationRequest,
	) -> TransitionResult<Self::Error> {
		info!(
			ran_ue_ngap_id = self.ran_ue_ngap_id.0,
			diagnostic = "Registration Request during authentication, restarting"
		);
		self.nas.pending_authentication = None;
		self.start_registration(req).await
	}
}

impl UeContext {
	async fn start_registration(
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

		// A restarted registration supersedes any pending downlink message.
		self.stop_nas_timer();
		self.store_mobile_identity(&req);
		self.nas.ue_security_capability = Some(ue_security_capability);
		// Kept for AMF re-allocation and for the Registration Accept.
		self.nas.registration_request = Some(req);

		let authentication_request = self.start_authentication(None).await?;
		Ok((GmmState::Unauthenticated, Some(authentication_request)))
	}

	fn store_mobile_identity(
		&mut self,
		req: &NasRegistrationRequest,
	) {
		match req.nas_5gs_mobile_identity.get_mobile_identity() {
			MobileIdentity::Suci(suci) => {
				// `Suci::to_string` is a hex dump; the SBI needs `suci-0-...`.
				self.suci = suci_to_sbi_string(suci.0).and_then(|s| NonEmptyString::new(s).ok());
				if self.suci.is_none() {
					warn!(
						ran_ue_ngap_id = self.ran_ue_ngap_id.0,
						diagnostic = "Unsupported or malformed SUCI"
					);
				}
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
