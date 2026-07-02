//! NAS retransmission timers T3560 (Authentication Request, Security Mode
//! Command) and T3550 (Registration Accept), TS 24.501 §10.2.

use std::time::Duration;

use tokio::sync::OwnedRwLockWriteGuard;
use tracing::{error, warn};

use super::security::{SHT_INTEGRITY_CIPHERED, SHT_INTEGRITY_NEW_CONTEXT, SHT_PLAIN};
use crate::{
	context::{GmmState, UeContext},
	ngap::manager::PinnedSendSyncFuture,
};

/// T3560 and T3550 default value (TS 24.501 Table 10.2.2).
const TIMER_VALUE: Duration = Duration::from_secs(6);
/// Retransmissions before the fifth expiry aborts the procedure.
const MAX_RETRANSMISSIONS: u8 = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NasTimer {
	/// Authentication Request / Security Mode Command (§5.4.1.3.7, §5.4.2.7).
	T3560,
	/// Registration Accept with a new 5G-GUTI (§5.5.1.2.8).
	T3550,
}

/// A downlink message awaiting the UE's answer.
#[derive(Debug, Clone)]
pub struct PendingRetransmission {
	pub timer: NasTimer,
	/// Plain message; it is re-protected with a fresh NAS COUNT each time.
	pub plain: Vec<u8>,
	/// Security header type to protect with (`SHT_PLAIN` for none).
	pub security_header_type: u8,
	pub retransmissions: u8,
	/// Distinguishes this run from earlier ones whose timers are still armed.
	pub id: u64,
}

impl UeContext {
	/// Remembers `plain` for retransmission and arms `timer`. Replaces any
	/// earlier pending message.
	pub(crate) fn start_nas_timer(
		&mut self,
		timer: NasTimer,
		plain: Vec<u8>,
		security_header_type: u8,
	) {
		self.nas.retransmission_id += 1;
		let id = self.nas.retransmission_id;
		self.nas.retransmission = Some(PendingRetransmission {
			timer,
			plain,
			security_header_type,
			retransmissions: 0,
			id,
		});
		self.arm_nas_timer(id);
	}

	/// Stops the running timer: the UE answered.
	pub(crate) fn stop_nas_timer(&mut self) {
		self.nas.retransmission = None;
	}

	fn arm_nas_timer(
		&self,
		id: u64,
	) {
		let gnb_context = self.gnb_context.clone();
		let ran_ue_ngap_id = self.ran_ue_ngap_id;
		tokio::spawn(async move {
			tokio::time::sleep(TIMER_VALUE).await;
			let closure = move |mut ue_context: OwnedRwLockWriteGuard<UeContext>| {
				Box::pin(async move { ue_context.on_nas_timer_expiry(id).await })
					as PinnedSendSyncFuture<()>
			};
			// The UE context may be gone (released); then there is nothing to do.
			let _ = gnb_context
				.ue_context_manager
				.with_context(ran_ue_ngap_id, closure)
				.await;
		});
	}

	async fn on_nas_timer_expiry(
		&mut self,
		id: u64,
	) {
		let Some(pending) = self.nas.retransmission.as_mut().filter(|p| p.id == id) else {
			return; // Answered or superseded.
		};

		if pending.retransmissions >= MAX_RETRANSMISSIONS {
			let timer = pending.timer;
			self.nas.retransmission = None;
			warn!(
				ran_ue_ngap_id = self.ran_ue_ngap_id.0,
				?timer,
				diagnostic = "NAS timer expired five times, aborting procedure"
			);
			match timer {
				// §5.4.1.3.7 (b), §5.4.2.7 (b): abort and release.
				NasTimer::T3560 => {
					self.nas.pending_authentication = None;
					self.nas.pending_security = None;
					self.set_gmm_state(GmmState::Deregistered);
					self.release_nas_connection().await;
				}
				// TODO: §5.5.1.2.8 (c): settle which 5G-GUTI stays valid.
				NasTimer::T3550 => {}
			}
			return;
		}

		pending.retransmissions += 1;
		let plain = pending.plain.clone();
		let security_header_type = pending.security_header_type;
		let protected = match security_header_type {
			SHT_PLAIN => Ok(plain),
			// The Security Mode Command is protected with the context it
			// announces, which is still pending.
			SHT_INTEGRITY_NEW_CONTEXT => match self.nas.pending_security.as_mut() {
				Some(context) => context.protect(&plain, SHT_INTEGRITY_NEW_CONTEXT),
				None => return,
			},
			_ => match self.nas.security.as_mut() {
				Some(context) => context.protect(&plain, SHT_INTEGRITY_CIPHERED),
				None => return,
			},
		};
		match protected {
			Ok(nas_pdu) => {
				if let Err(err) = self.send_downlink_nas_transport(nas_pdu).await {
					error!(
						ran_ue_ngap_id = self.ran_ue_ngap_id.0,
						diagnostic = "Failed to retransmit NAS message",
						error = ?err
					);
				}
				self.arm_nas_timer(id);
			}
			Err(err) => error!(
				ran_ue_ngap_id = self.ran_ue_ngap_id.0,
				diagnostic = "Failed to protect NAS retransmission",
				error = %err
			),
		}
	}
}
