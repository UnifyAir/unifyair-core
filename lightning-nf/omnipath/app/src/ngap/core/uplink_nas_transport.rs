//! Uplink NAS Transport (TS 38.413 §8.6.3): carries a UE's NAS message after
//! the Initial UE Message.

use std::sync::Arc;

use ngap_models::{
	AmfUeNgapId,
	Cause,
	CauseRadioNetwork,
	ErrorIndication,
	RanUeNgapId,
	UplinkNasTransport,
};
use thiserror::Error;
use tokio::sync::OwnedRwLockWriteGuard;

use crate::{
	context::{GnbContext, NgapContext, UeContext},
	ngap::{
		engine::{EmptyResponse, NgapRequestHandler, NgapResponseError},
		manager::PinnedSendSyncFuture,
	},
};

impl NgapRequestHandler<UplinkNasTransport, Arc<GnbContext>> for NgapContext {
	type Success = EmptyResponse;
	type Failure = EmptyResponse;
	type Error = UplinkNasTransportError;

	async fn handle_request(
		&self,
		state: Arc<GnbContext>,
		request: UplinkNasTransport,
	) -> Result<Self::Success, NgapResponseError<Self::Failure, Self::Error>> {
		let UplinkNasTransport {
			amf_ue_ngap_id,
			ran_ue_ngap_id,
			nas_pdu,
			user_location_information,
			..
		} = request;

		let closure = move |mut ue_context: OwnedRwLockWriteGuard<UeContext>| {
			Box::pin(async move {
				if ue_context.amf_ue_ngap_id != amf_ue_ngap_id {
					return Err(ue_context.amf_ue_ngap_id);
				}
				ue_context.update_location(&user_location_information);
				ue_context.handle_nas(nas_pdu.0).await;
				Ok(())
			}) as PinnedSendSyncFuture<Result<(), AmfUeNgapId>>
		};

		// §10.6: answer UE-associated messages with unknown or inconsistent
		// UE NGAP IDs with an Error Indication.
		match state
			.ue_context_manager
			.with_context(ran_ue_ngap_id, closure)
			.await
		{
			Ok(Ok(())) => Ok(EmptyResponse::new()),
			Ok(Err(expected)) => Err(NgapResponseError::new_generic_error(
				error_indication(
					CauseRadioNetwork::InconsistentRemoteUeNgapId,
					amf_ue_ngap_id,
					ran_ue_ngap_id,
				),
				UplinkNasTransportError::InconsistentAmfUeNgapId {
					ran_ue_ngap_id,
					received: amf_ue_ngap_id,
					expected,
				},
			)),
			Err(_) => Err(NgapResponseError::new_generic_error(
				error_indication(
					CauseRadioNetwork::UnknownLocalUeNgapId,
					amf_ue_ngap_id,
					ran_ue_ngap_id,
				),
				UplinkNasTransportError::UeContextNotFound(ran_ue_ngap_id),
			)),
		}
	}
}

fn error_indication(
	cause: CauseRadioNetwork,
	amf_ue_ngap_id: AmfUeNgapId,
	ran_ue_ngap_id: RanUeNgapId,
) -> ErrorIndication {
	ErrorIndication {
		amf_ue_ngap_id: Some(amf_ue_ngap_id),
		ran_ue_ngap_id: Some(ran_ue_ngap_id),
		cause: Some(Cause::RadioNetwork(cause)),
		..Default::default()
	}
}

#[derive(Debug, Error)]
pub enum UplinkNasTransportError {
	#[error("UeContextNotFound: no UE context for {0:?}")]
	UeContextNotFound(RanUeNgapId),

	#[error(
		"InconsistentAmfUeNgapId: {ran_ue_ngap_id:?} has {expected:?}, message carried {received:?}"
	)]
	InconsistentAmfUeNgapId {
		ran_ue_ngap_id: RanUeNgapId,
		received: AmfUeNgapId,
		expected: AmfUeNgapId,
	},
}
