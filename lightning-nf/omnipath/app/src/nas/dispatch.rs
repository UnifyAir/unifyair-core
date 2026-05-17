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

use super::{
	NasMessageHandle,
	codec::{check_plain_5gmm, encode_5gmm_status},
	error::{IntoNasReply, NasReply},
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
		if let Err(err) = check_plain_5gmm(&nas_pdu) {
			// TODO: verify and decipher once NAS security is established.
			warn!(
				ran_ue_ngap_id = self.ran_ue_ngap_id.0,
				diagnostic = "Dropping NAS PDU",
				error = %err
			);
			return;
		}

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

	fn set_gmm_state(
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

	async fn send_nas_reply(
		&mut self,
		reply: NasReply,
	) {
		let (nas_pdu, release_connection) = match reply {
			NasReply::Drop => return,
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
		if let Err(err) = self.send_downlink_nas_transport(nas_pdu).await {
			error!(
				ran_ue_ngap_id = self.ran_ue_ngap_id.0,
				diagnostic = "Failed to send Downlink NAS Transport",
				error = ?err
			);
		}
		if release_connection {
			// The gNB delivers the NAS PDU above before releasing the RRC
			// connection; the context is dropped on UE Context Release Complete.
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
