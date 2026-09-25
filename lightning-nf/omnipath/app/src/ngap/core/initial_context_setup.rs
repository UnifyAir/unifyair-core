//! Initial Context Setup outcome (TS 38.413 §8.3.1): the gNB answers the
//! request the AMF sent with the Registration Accept.

use std::sync::Arc;

use ngap_models::{
	AmfUeNgapId,
	InitialContextSetupFailure,
	InitialContextSetupResponse,
	RanUeNgapId,
};
use tokio::sync::OwnedRwLockWriteGuard;
use tracing::{info, warn};

use crate::{
	context::{GmmState, GnbContext, NgapContext, UeContext},
	ngap::manager::PinnedSendSyncFuture,
};

impl NgapContext {
	pub async fn handle_initial_context_setup_response(
		&self,
		gnb_context: Arc<GnbContext>,
		response: InitialContextSetupResponse,
	) {
		let InitialContextSetupResponse {
			amf_ue_ngap_id,
			ran_ue_ngap_id,
			..
		} = response;
		with_matching_ue(
			&gnb_context,
			amf_ue_ngap_id,
			ran_ue_ngap_id,
			move |mut ue_context| {
				ue_context.ran_ue_context_established = true;
				info!(
					ran_ue_ngap_id = ran_ue_ngap_id.0,
					diagnostic = "Initial Context Setup succeeded"
				);
				Box::pin(async {})
			},
		)
		.await;
	}

	pub async fn handle_initial_context_setup_failure(
		&self,
		gnb_context: Arc<GnbContext>,
		failure: InitialContextSetupFailure,
	) {
		let InitialContextSetupFailure {
			amf_ue_ngap_id,
			ran_ue_ngap_id,
			cause,
			..
		} = failure;
		with_matching_ue(
			&gnb_context,
			amf_ue_ngap_id,
			ran_ue_ngap_id,
			move |mut ue_context| {
				warn!(
					ran_ue_ngap_id = ran_ue_ngap_id.0,
					cause = ?cause,
					diagnostic = "Initial Context Setup failed, releasing UE"
				);
				Box::pin(async move { abort_registration(&mut ue_context).await })
			},
		)
		.await;
	}
}

/// Without a UE context in the gNB the registration cannot complete: stop
/// waiting for Registration Complete and release the UE.
async fn abort_registration(ue_context: &mut UeContext) {
	ue_context.stop_nas_timer();
	ue_context.set_gmm_state(GmmState::Deregistered);
	ue_context.release_nas_connection().await;
}

/// Runs `action` on the UE's context, through its queue, if the AMF UE NGAP
/// ID matches the stored one; logs and ignores the message otherwise.
async fn with_matching_ue<F>(
	gnb_context: &GnbContext,
	amf_ue_ngap_id: AmfUeNgapId,
	ran_ue_ngap_id: RanUeNgapId,
	action: F,
) where
	F: FnOnce(OwnedRwLockWriteGuard<UeContext>) -> PinnedSendSyncFuture<()> + Send + Sync + 'static,
{
	let closure = move |ue_context: OwnedRwLockWriteGuard<UeContext>| {
		Box::pin(async move {
			if ue_context.amf_ue_ngap_id != amf_ue_ngap_id {
				return Err(ue_context.amf_ue_ngap_id);
			}
			action(ue_context).await;
			Ok(())
		}) as PinnedSendSyncFuture<Result<(), AmfUeNgapId>>
	};
	match gnb_context
		.ue_context_manager
		.with_context(ran_ue_ngap_id, closure)
		.await
	{
		Ok(Ok(())) => {}
		Ok(Err(expected)) => warn!(
			ran_ue_ngap_id = ran_ue_ngap_id.0,
			received = amf_ue_ngap_id.0,
			expected = expected.0,
			diagnostic = "Initial Context Setup outcome with inconsistent AMF UE NGAP ID"
		),
		Err(_) => warn!(
			ran_ue_ngap_id = ran_ue_ngap_id.0,
			diagnostic = "Initial Context Setup outcome for unknown UE"
		),
	}
}
