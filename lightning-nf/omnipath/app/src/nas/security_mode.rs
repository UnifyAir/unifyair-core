//! NAS security mode control (TS 24.501 §5.4.2, TS 33.501 §6.7.2).

use nas_models::{
	TlvError,
	message::{NasSecurityModeComplete, NasSecurityModeReject},
	types::{FiveGmmCause, MobileIdentity},
};
use nas_security::SecurityError;
use ngap_models::NgapPdu;
use non_empty_string::NonEmptyString;
use thiserror::Error;
use tracing::{info, warn};

use super::{
	InvalidStateTransition,
	NasMessageHandle,
	codec::{ABBA_DEFAULT, encode_security_mode_command},
	error::{IntoNasReply, NasReply},
	interface::TransitionResult,
	registration_accept::RegistrationAcceptAbort,
	subscription::SubscriptionAbort,
	retransmission::NasTimer,
	security::{NasSecurityContext, SHT_INTEGRITY_NEW_CONTEXT, select_algorithms, supi_value},
};
use crate::context::{GmmState, UeContext, app_context::get_global_app_context};

/// The Security Mode Command could not be sent.
#[derive(Debug, Error)]
pub enum SecurityModeAbort {
	#[error("No K_SEAF: authentication has not completed")]
	NoKseaf,

	#[error("No SUPI from authentication")]
	NoSupi,

	#[error("No UE security capability stored")]
	NoUeSecurityCapability,

	#[error("No integrity algorithm supported by both the UE and the AMF")]
	CapabilityMismatch,

	#[error("Failed to encode Security Mode Command: {0}")]
	Encode(#[from] TlvError),

	#[error("Failed to protect Security Mode Command: {0}")]
	Protect(#[from] SecurityError),
}

impl SecurityModeAbort {
	pub(crate) fn registration_reject_reply(&self) -> NasReply {
		let cause = match self {
			// §5.4.2.5 / cause #23.
			SecurityModeAbort::CapabilityMismatch => FiveGmmCause::ue_security_capabilities_mismatch(),
			_ => FiveGmmCause::protocol_error_unspecified(),
		};
		NasReply::registration_reject(cause)
	}
}

impl UeContext {
	/// Derives a new NAS security context from K_SEAF, selects algorithms
	/// and returns the Downlink NAS Transport carrying the Security Mode
	/// Command, integrity protected with the new context (§5.4.2.2).
	pub(crate) async fn start_security_mode(&mut self) -> Result<NgapPdu, SecurityModeAbort> {
		let kseaf = self.nas.kseaf.ok_or(SecurityModeAbort::NoKseaf)?;
		let supi = self.supi.as_ref().ok_or(SecurityModeAbort::NoSupi)?.to_string();
		let ue_capability = self
			.nas
			.ue_security_capability
			.clone()
			.ok_or(SecurityModeAbort::NoUeSecurityCapability)?;
		let capability_octets: Vec<u8> = ue_capability.clone().into();
		let (ue_ea, ue_ia) = match capability_octets.as_slice() {
			[ea, ia, ..] => (*ea, *ia),
			_ => return Err(SecurityModeAbort::NoUeSecurityCapability),
		};

		let app_context = get_global_app_context().await;
		let (integrity, ciphering) =
			select_algorithms(&app_context.get_config().nas_security, ue_ea, ue_ia)
				.ok_or(SecurityModeAbort::CapabilityMismatch)?;

		let ngksi = self.nas.ngksi.unwrap_or(0);
		let mut context = NasSecurityContext::new(
			&kseaf,
			supi_value(&supi),
			&ABBA_DEFAULT,
			ngksi,
			integrity,
			ciphering,
		);
		// TODO: request the full Registration Request (RINMR) when the
		// initial one was not integrity protected with a valid context.
		let command = encode_security_mode_command(
			ciphering as u8,
			integrity as u8,
			ngksi,
			ue_capability,
			true,
		)?;
		let protected = context.protect(&command, SHT_INTEGRITY_NEW_CONTEXT)?;
		self.nas.pending_security = Some(context);
		self.start_nas_timer(NasTimer::T3560, command, SHT_INTEGRITY_NEW_CONTEXT);

		info!(
			ran_ue_ngap_id = self.ran_ue_ngap_id.0,
			?integrity,
			?ciphering,
			diagnostic = "Sending Security Mode Command"
		);
		Ok(self.downlink_nas_transport_pdu(protected))
	}
}

// --- Security Mode Complete --------------------------------------------------

#[derive(Debug, Error)]
pub enum SecurityModeCompleteError {
	#[error(transparent)]
	InvalidState(#[from] InvalidStateTransition<NasSecurityModeComplete>),

	#[error(transparent)]
	Tlv(#[from] TlvError),

	/// Not verified with the new context: discard (§4.4.4.3).
	#[error("Security Mode Complete not protected with the new security context")]
	NotProtected,

	#[error(transparent)]
	Subscription(#[from] SubscriptionAbort),

	#[error(transparent)]
	Accept(#[from] RegistrationAcceptAbort),
}

impl IntoNasReply for SecurityModeCompleteError {
	fn into_nas_reply(self) -> NasReply {
		match self {
			Self::InvalidState(_) => {
				NasReply::Status(FiveGmmCause::message_type_not_compatible_with_protocol_state())
			}
			Self::Tlv(_) => NasReply::Status(FiveGmmCause::semantically_incorrect_message()),
			Self::NotProtected => NasReply::Drop,
			Self::Subscription(abort) => abort.registration_reject_reply(),
			Self::Accept(abort) => abort.registration_reject_reply(),
		}
	}
}

impl NasMessageHandle<NasSecurityModeComplete> for UeContext {
	type Error = SecurityModeCompleteError;

	async fn state_transition_authenticated(
		&mut self,
		req: NasSecurityModeComplete,
	) -> TransitionResult<Self::Error> {
		// The uplink check takes the new context into use only when this
		// message verified with it; anything else is not a valid completion.
		if self.nas.security.is_none() || self.nas.pending_security.is_some() {
			return Err(SecurityModeCompleteError::NotProtected);
		}
		self.stop_nas_timer();

		if let Some(identity) = &req.nas_imeisv {
			if let MobileIdentity::Imeisv(imeisv) = identity.get_mobile_identity() {
				self.pei = NonEmptyString::new(imeisv.to_string()).ok();
			}
		}
		// TODO: process the NAS message container (full Registration Request).

		info!(
			ran_ue_ngap_id = self.ran_ue_ngap_id.0,
			diagnostic = "NAS security established"
		);
		self.register_with_udm().await?;
		let registration_accept = self.build_registration_accept().await?;
		Ok((GmmState::SecurityModeDone, Some(registration_accept)))
	}
}

// --- Security Mode Reject ----------------------------------------------------

#[derive(Debug, Error)]
pub enum SecurityModeRejectError {
	#[error(transparent)]
	InvalidState(#[from] InvalidStateTransition<NasSecurityModeReject>),

	#[error(transparent)]
	Tlv(#[from] TlvError),

	#[error("UE rejected the Security Mode Command, cause {0}")]
	Rejected(u8),
}

impl IntoNasReply for SecurityModeRejectError {
	fn into_nas_reply(self) -> NasReply {
		match self {
			Self::InvalidState(_) => {
				NasReply::Status(FiveGmmCause::message_type_not_compatible_with_protocol_state())
			}
			Self::Tlv(_) => NasReply::Status(FiveGmmCause::semantically_incorrect_message()),
			// §5.4.2.5: abort the procedure that started security mode
			// control (the registration) and release the connection.
			Self::Rejected(_) => NasReply::Release {
				next_state: GmmState::Deregistered,
			},
		}
	}
}

impl NasMessageHandle<NasSecurityModeReject> for UeContext {
	type Error = SecurityModeRejectError;

	async fn state_transition_authenticated(
		&mut self,
		req: NasSecurityModeReject,
	) -> TransitionResult<Self::Error> {
		self.stop_nas_timer();
		self.nas.pending_security = None;
		let cause = req.nas_5gmm_cause.get_raw_cause_value();
		warn!(
			ran_ue_ngap_id = self.ran_ue_ngap_id.0,
			cause,
			diagnostic = "Security Mode Reject from UE"
		);
		Err(SecurityModeRejectError::Rejected(cause))
	}
}
