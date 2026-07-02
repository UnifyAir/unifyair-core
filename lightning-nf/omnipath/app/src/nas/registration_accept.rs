//! Completing registration (TS 24.501 §5.5.1.2.4): Registration Accept with
//! a new 5G-GUTI, then Registration Complete.

use std::num::NonZeroU32;

use nas_models::{
	TlvError,
	message::NasRegistrationComplete,
	types::{FiveGmmCause, GmmCauseValue},
};
use nas_security::SecurityError;
use ngap_models::{NgapPdu, PlmnIdentity, Snssai as NgapSnssai, Tac as NgapTac};
use non_empty_string::NonEmptyString;
use thiserror::Error;
use tracing::info;
use uuid::Uuid;

use super::{
	InvalidStateTransition,
	NasMessageHandle,
	codec::{
		Guti,
		SNssai,
		decode_nssai,
		encode_registration_accept,
		encode_tai_list,
		select_allowed_nssai,
	},
	error::{IntoNasReply, NasReply},
	interface::TransitionResult,
	retransmission::NasTimer,
	security::SHT_INTEGRITY_CIPHERED,
};
use crate::{
	context::{GmmState, UeContext, app_context::get_global_app_context},
	utils::convert,
};

/// The Registration Accept could not be built.
#[derive(Debug, Error)]
pub enum RegistrationAcceptAbort {
	#[error("UE location (TAI) unknown")]
	NoTai,

	#[error("UE's tracking area is not served by this AMF")]
	TrackingAreaNotAllowed,

	#[error("Failed to encode Registration Accept: {0}")]
	Encode(#[from] TlvError),

	#[error("Failed to protect Registration Accept: {0}")]
	Protect(#[from] SecurityError),
}

impl RegistrationAcceptAbort {
	pub(crate) fn registration_reject_reply(&self) -> NasReply {
		let cause = match self {
			// Cause #12 (§5.5.1.2.5).
			Self::TrackingAreaNotAllowed => FiveGmmCause::new(GmmCauseValue::TrackingAreaNotAllowed),
			_ => FiveGmmCause::protocol_error_unspecified(),
		};
		NasReply::registration_reject(cause)
	}
}

fn to_snssai(snssai: &NgapSnssai) -> SNssai {
	SNssai {
		sst: snssai.sst.0[0],
		sd: snssai.sd.as_ref().map(|sd| sd.0),
	}
}

/// A random, non-reserved 5G-TMSI. 5G-TMSIs should be unpredictable
/// (TS 33.501 §6.12.3).
fn new_tmsi() -> NonZeroU32 {
	loop {
		let bytes = Uuid::new_v4().into_bytes();
		let tmsi = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
		// TODO: check uniqueness once UEs can be looked up by 5G-GUTI.
		if let Some(tmsi) = NonZeroU32::new(tmsi).filter(|t| t.get() != u32::MAX) {
			return tmsi;
		}
	}
}

impl UeContext {
	/// Assigns a 5G-GUTI and returns the Downlink NAS Transport carrying the
	/// protected Registration Accept.
	pub(crate) async fn build_registration_accept(
		&mut self,
	) -> Result<NgapPdu, RegistrationAcceptAbort> {
		let tai = self.tai.clone().ok_or(RegistrationAcceptAbort::NoTai)?;
		let app_context = get_global_app_context().await;
		let config = app_context.get_config();

		let served_ta = config.support_tai_list.iter().any(|served| {
			convert::<_, PlmnIdentity>(&served.plmn_id).0 == tai.plmn_identity.0
				&& convert::<_, NgapTac>(&served.tac).0 == tai.tac.0
		});
		if !served_ta {
			return Err(RegistrationAcceptAbort::TrackingAreaNotAllowed);
		}

		// TODO: use the subscribed NSSAI from the UDM (Nudm_SDM).
		let served_nssai: Vec<SNssai> = config
			.plmn_support_list
			.iter()
			.filter(|item| convert::<_, PlmnIdentity>(&item.plmn_id).0 == tai.plmn_identity.0)
			.flat_map(|item| item.snssai_list.iter())
			.map(|snssai| to_snssai(&convert::<_, NgapSnssai>(snssai)))
			.collect();
		let requested_nssai = self
			.nas
			.registration_request
			.as_ref()
			.and_then(|req| req.nas_requested_nssai.clone())
			.and_then(|nssai| decode_nssai(&Vec::<u8>::from(nssai)))
			.unwrap_or_default();
		let allowed_nssai = select_allowed_nssai(&served_nssai, &requested_nssai);

		let guami = config.served_guami_list.first().clone();
		let tmsi = new_tmsi();
		let guti = Guti {
			plmn: convert::<_, PlmnIdentity>(&guami.plmn_id).0,
			amf_region_id: guami.amf_id.region_id.inner(),
			amf_set_id: guami.amf_id.set_id.inner(),
			amf_pointer: guami.amf_id.pointer_id,
			tmsi: tmsi.get(),
		};
		// The registration area is the UE's current tracking area.
		let tai_list = encode_tai_list(tai.plmn_identity.0, &[tai.tac.0]);
		let accept = encode_registration_accept(&guti, tai_list, &allowed_nssai)?;
		drop(config);
		let protected = self.protect_downlink(accept.clone())?;
		self.start_nas_timer(NasTimer::T3550, accept, SHT_INTEGRITY_CIPHERED);

		// TODO: register with the UDM (Nudm_UECM) and get the access and
		// mobility policy (Npcf) before accepting.
		self.tmsi = Some(tmsi);
		let amf_id = (u32::from(guti.amf_region_id) << 16)
			| (u32::from(guti.amf_set_id) << 6)
			| u32::from(guti.amf_pointer);
		self.guti = NonEmptyString::new(format!(
			"{}{}{amf_id:06x}{:08x}",
			guami.plmn_id.mcc, guami.plmn_id.mnc, guti.tmsi
		))
		.ok();
		info!(
			ran_ue_ngap_id = self.ran_ue_ngap_id.0,
			guti = self.guti.as_ref().map(|g| g.as_str()),
			allowed_nssai = ?allowed_nssai,
			diagnostic = "Sending Registration Accept"
		);
		// TODO: deliver via Initial Context Setup when the gNB requested a UE
		// context.
		Ok(self.downlink_nas_transport_pdu(protected))
	}
}

// --- Registration Complete ---------------------------------------------------

#[derive(Debug, Error)]
pub enum RegistrationCompleteError {
	#[error(transparent)]
	InvalidState(#[from] InvalidStateTransition<NasRegistrationComplete>),

	#[error(transparent)]
	Tlv(#[from] TlvError),
}

impl IntoNasReply for RegistrationCompleteError {
	fn into_nas_reply(self) -> NasReply {
		match self {
			Self::InvalidState(_) => {
				NasReply::Status(FiveGmmCause::message_type_not_compatible_with_protocol_state())
			}
			Self::Tlv(_) => NasReply::Status(FiveGmmCause::semantically_incorrect_message()),
		}
	}
}

impl NasMessageHandle<NasRegistrationComplete> for UeContext {
	type Error = RegistrationCompleteError;

	/// The UE acknowledged the Registration Accept and its new 5G-GUTI.
	async fn state_transition_security_mode_done(
		&mut self,
		_req: NasRegistrationComplete,
	) -> TransitionResult<Self::Error> {
		self.stop_nas_timer();
		// TODO: forward the SOR transparent container to the UDM if present.
		self.nas.registration_request = None;
		info!(
			ran_ue_ngap_id = self.ran_ue_ngap_id.0,
			supi = self.supi.as_ref().map(|s| s.as_str()),
			diagnostic = "UE registered"
		);
		Ok((GmmState::Registered, None))
	}
}
