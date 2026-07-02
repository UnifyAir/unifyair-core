//! Entry point for uplink NAS: decode, dispatch by GMM state, reply.

use std::fmt::Debug;

use bytes::Bytes;
use nas_models::{
	TlvDecode,
	error::NasParsingError,
	parser::GmmMessage,
	types::FiveGmmCause,
};
use ngap_models::{CauseNas, NgapPdu};
use tracing::{error, info, warn};

use nas_security::SecurityError;
use thiserror::Error;

use super::{
	NasMessageHandle,
	codec::{EPD_5GMM, NasHeaderError, check_plain_5gmm, encode_5gmm_status},
	error::{IntoNasReply, NasReply},
	security::{
		PROTECTED_HEADER_LEN,
		SHT_INTEGRITY_CIPHERED,
		SHT_INTEGRITY_CIPHERED_NEW_CONTEXT,
		SHT_INTEGRITY_NEW_CONTEXT,
		SHT_PLAIN,
		UnprotectError,
	},
};
use crate::{
	context::{GmmState, UeContext},
	ngap::engine::controller::encode_and_write_ngap_pdu,
};

impl UeContext {
	/// Handles one uplink NAS PDU from this UE.
	///
	/// Runs inside the UE's `ContextQueue`, so messages for the same UE are
	/// processed strictly in order.
	pub async fn handle_nas(
		&mut self,
		nas_pdu: Vec<u8>,
	) {
		let nas_pdu = match self.unprotect_uplink(&nas_pdu) {
			Ok(plain) => plain,
			Err(err) => {
				// §4.4.4.3: messages failing the security checks are discarded.
				warn!(
					ran_ue_ngap_id = self.ran_ue_ngap_id.0,
					diagnostic = "Dropping NAS PDU",
					error = %err
				);
				return;
			}
		};

		let mut bytes = Bytes::from(nas_pdu);
		let message = match GmmMessage::try_from(&mut bytes) {
			Ok(message) => message,
			Err(err) => {
				warn!(
					ran_ue_ngap_id = self.ran_ue_ngap_id.0,
					diagnostic = "Failed to decode 5GMM message",
					error = %err
				);
				// §7.3 / §7.4 error handling.
				let cause = match err {
					NasParsingError::UnknownNasPdu => {
						FiveGmmCause::message_type_non_existent_or_not_implemented()
					}
					NasParsingError::InvalidNasPdu | NasParsingError::TlvError(_) => {
						FiveGmmCause::invalid_mandatory_information()
					}
				};
				self.send_nas_reply(NasReply::Status(cause)).await;
				return;
			}
		};

		match message {
			GmmMessage::RegistrationRequest(req) => self.dispatch(req).await,
			GmmMessage::AuthenticationResponse(req) => self.dispatch(req).await,
			GmmMessage::AuthenticationFailure(req) => self.dispatch(req).await,
			GmmMessage::SecurityModeComplete(req) => self.dispatch(req).await,
			GmmMessage::SecurityModeReject(req) => self.dispatch(req).await,
			GmmMessage::RegistrationComplete(req) => self.dispatch(req).await,
			// §5.4.7: a received 5GMM STATUS causes no state change.
			GmmMessage::GmmStatus(status) => {
				warn!(
					ran_ue_ngap_id = self.ran_ue_ngap_id.0,
					diagnostic = "5GMM STATUS received from UE",
					cause = status.nas_5gmm_cause.get_raw_cause_value()
				);
			}
			other => {
				warn!(
					ran_ue_ngap_id = self.ran_ue_ngap_id.0,
					diagnostic = "Unhandled 5GMM message",
					message = ?other
				);
				self.send_nas_reply(NasReply::Status(
					FiveGmmCause::message_type_non_existent_or_not_implemented(),
				))
				.await;
			}
		}
	}

	/// Runs `req` through its `NasMessageHandle` impl for the current state,
	/// then applies the resulting state and sends the response.
	async fn dispatch<Req>(
		&mut self,
		req: Req,
	) where
		Req: TlvDecode + Debug + Send + Sync + 'static,
		Self: NasMessageHandle<Req>,
		<Self as NasMessageHandle<Req>>::Error: IntoNasReply,
	{
		let from_state = self.gmm_state;
		match self.state_transition(from_state, req).await {
			Ok((next_state, response)) => {
				self.set_gmm_state(next_state);
				if let Some(pdu) = response {
					self.send_ngap(pdu).await;
				}
			}
			Err(err) => {
				warn!(
					ran_ue_ngap_id = self.ran_ue_ngap_id.0,
					state = %from_state,
					diagnostic = "NAS message handling failed",
					error = ?err
				);
				self.send_nas_reply(err.into_nas_reply()).await;
			}
		}
	}

	pub(crate) fn set_gmm_state(
		&mut self,
		next_state: GmmState,
	) {
		let from_state = self.gmm_state;
		if from_state == next_state {
			return;
		}
		if !from_state.can_transition_to(next_state) {
			warn!(
				ran_ue_ngap_id = self.ran_ue_ngap_id.0,
				diagnostic = "Unexpected GMM state transition",
				from = %from_state,
				to = %next_state
			);
		}
		info!(
			ran_ue_ngap_id = self.ran_ue_ngap_id.0,
			from = %from_state,
			to = %next_state,
			diagnostic = "GMM state change"
		);
		self.gmm_state = next_state;
	}

	/// Checks an uplink NAS PDU against the UE's security state and returns
	/// the plain 5GMM message (TS 24.501 §4.4.4.3, §4.4.6).
	fn unprotect_uplink(
		&mut self,
		pdu: &[u8],
	) -> Result<Vec<u8>, UplinkSecurityError> {
		if pdu.len() < 3 {
			return Err(NasHeaderError::TooShort(pdu.len()).into());
		}
		if pdu[0] != EPD_5GMM {
			return Err(NasHeaderError::NotGmm(pdu[0]).into());
		}
		let security_header_type = pdu[1] & 0x0F;

		if security_header_type == SHT_PLAIN {
			// Once security is active only a few messages may be plain.
			if self.nas.security.is_some() && !PLAIN_ALLOWED_WITH_SECURITY.contains(&pdu[2]) {
				return Err(UplinkSecurityError::PlainNotAllowed(pdu[2]));
			}
			return Ok(pdu.to_vec());
		}

		let new_context = matches!(
			security_header_type,
			SHT_INTEGRITY_NEW_CONTEXT | SHT_INTEGRITY_CIPHERED_NEW_CONTEXT
		);
		let context = if new_context {
			self.nas.pending_security.as_mut()
		} else {
			self.nas.security.as_mut()
		};
		let plain = match context {
			Some(context) => {
				let plain = context.unprotect(pdu)?;
				if new_context {
					// §5.4.2.3: the verified new context is now in use.
					self.nas.security = self.nas.pending_security.take();
				}
				plain
			}
			// No matching context (e.g. the AMF lost it): an integrity-only
			// Registration Request is processed as if unprotected, and
			// authentication will follow (§4.4.4.3).
			None if !matches!(security_header_type, SHT_INTEGRITY_CIPHERED | SHT_INTEGRITY_CIPHERED_NEW_CONTEXT)
				&& pdu.len() > PROTECTED_HEADER_LEN
				&& pdu.get(PROTECTED_HEADER_LEN + 2) == Some(&MSG_REGISTRATION_REQUEST) =>
			{
				pdu[PROTECTED_HEADER_LEN..].to_vec()
			}
			None => return Err(UplinkSecurityError::NoContext(security_header_type)),
		};
		check_plain_5gmm(&plain)?;
		Ok(plain)
	}

	/// Protects a plain downlink NAS message when a security context is in
	/// use (integrity protected and ciphered, §4.4.5); otherwise returns it.
	pub(crate) fn protect_downlink(
		&mut self,
		plain: Vec<u8>,
	) -> Result<Vec<u8>, SecurityError> {
		match self.nas.security.as_mut() {
			Some(context) => context.protect(&plain, SHT_INTEGRITY_CIPHERED),
			None => Ok(plain),
		}
	}

	async fn send_nas_reply(
		&mut self,
		reply: NasReply,
	) {
		let (nas_pdu, release_connection) = match reply {
			NasReply::Drop => return,
			NasReply::Release { next_state } => {
				self.set_gmm_state(next_state);
				self.release_nas_connection().await;
				return;
			}
			NasReply::Reply {
				nas_pdu,
				next_state,
				release_connection,
			} => {
				self.set_gmm_state(next_state);
				(nas_pdu, release_connection)
			}
			NasReply::Status(cause) => match encode_5gmm_status(cause) {
				Ok(nas_pdu) => (nas_pdu, false),
				Err(err) => {
					error!(diagnostic = "Failed to encode 5GMM STATUS", error = ?err);
					return;
				}
			},
		};
		let nas_pdu = match self.protect_downlink(nas_pdu) {
			Ok(nas_pdu) => nas_pdu,
			Err(err) => {
				error!(diagnostic = "Failed to protect downlink NAS", error = %err);
				return;
			}
		};
		if let Err(err) = self.send_downlink_nas_transport(nas_pdu).await {
			error!(
				ran_ue_ngap_id = self.ran_ue_ngap_id.0,
				diagnostic = "Failed to send Downlink NAS Transport",
				error = ?err
			);
		}
		if release_connection {
			// The gNB delivers the NAS PDU above before releasing the RRC
			// connection.
			self.release_nas_connection().await;
		}
	}

	/// Releases the N2 UE context; the context is dropped on UE Context
	/// Release Complete.
	pub(crate) async fn release_nas_connection(&self) {
		if let Err(err) = self
			.send_ue_context_release_command(CauseNas::NormalRelease)
			.await
		{
			error!(
				ran_ue_ngap_id = self.ran_ue_ngap_id.0,
				diagnostic = "Failed to send UE Context Release Command",
				error = ?err
			);
		}
	}

	async fn send_ngap(
		&self,
		pdu: NgapPdu,
	) {
		if let Err(err) =
			encode_and_write_ngap_pdu(self.gnb_context.tnla_association.as_ref(), pdu).await
		{
			error!(
				ran_ue_ngap_id = self.ran_ue_ngap_id.0,
				diagnostic = "Failed to send NGAP PDU",
				error = ?err
			);
		}
	}
}

/// 5GMM message types (TS 24.501 Table 9.7.1).
const MSG_REGISTRATION_REQUEST: u8 = 0x41;

/// Messages the AMF accepts without integrity protection even when a
/// security context is in use (TS 24.501 §4.4.4.3): Registration Request,
/// Deregistration Request (UE originating), Deregistration Accept (UE
/// terminated), Authentication Response, Authentication Failure, Identity
/// Response and Security Mode Reject.
const PLAIN_ALLOWED_WITH_SECURITY: [u8; 7] = [0x41, 0x45, 0x48, 0x57, 0x59, 0x5C, 0x5F];

#[derive(Debug, Error)]
pub enum UplinkSecurityError {
	#[error(transparent)]
	Header(#[from] NasHeaderError),

	#[error(transparent)]
	Unprotect(#[from] UnprotectError),

	#[error("Message type {0:#04x} must be integrity protected")]
	PlainNotAllowed(u8),

	#[error("No NAS security context for security header type {0}")]
	NoContext(u8),
}
