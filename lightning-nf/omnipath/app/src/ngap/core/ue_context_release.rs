//! UE Context Release (TS 38.413 §8.3.3): the gNB confirms a release the AMF
//! commanded, after which the AMF drops the UE context.

use std::sync::Arc;

use ngap_models::{AmfUeNgapId, UeContextReleaseComplete};
use tokio::sync::OwnedRwLockWriteGuard;
use tracing::{info, warn};

use crate::{
	context::{GnbContext, NgapContext, UeContext},
	ngap::manager::PinnedSendSyncFuture,
};

impl NgapContext {
	pub async fn handle_ue_context_release_complete(
		&self,
		gnb_context: Arc<GnbContext>,
		complete: UeContextReleaseComplete,
	) {
		let UeContextReleaseComplete {
			amf_ue_ngap_id,
			ran_ue_ngap_id,
			..
		} = complete;

		// Read the stored AMF UE NGAP ID through the queue, so this waits for
		// any NAS handling still in flight for the UE.
		let closure = |ue_context: OwnedRwLockWriteGuard<UeContext>| {
			let stored = ue_context.amf_ue_ngap_id;
			Box::pin(async move { stored }) as PinnedSendSyncFuture<AmfUeNgapId>
		};
		match gnb_context
			.ue_context_manager
			.with_context(ran_ue_ngap_id, closure)
			.await
		{
			Ok(stored) if stored == amf_ue_ngap_id => {
				gnb_context
					.ue_context_manager
					.remove_context(&ran_ue_ngap_id)
					.await;
				info!(
					ran_ue_ngap_id = ran_ue_ngap_id.0,
					amf_ue_ngap_id = amf_ue_ngap_id.0,
					diagnostic = "UE context released"
				);
			}
			Ok(stored) => warn!(
				ran_ue_ngap_id = ran_ue_ngap_id.0,
				received = amf_ue_ngap_id.0,
				expected = stored.0,
				diagnostic = "UE Context Release Complete with inconsistent AMF UE NGAP ID"
			),
			Err(_) => warn!(
				ran_ue_ngap_id = ran_ue_ngap_id.0,
				diagnostic = "UE Context Release Complete for unknown UE"
			),
		}
	}
}
