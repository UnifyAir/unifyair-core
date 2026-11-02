//! Completing registration (TS 24.501 §5.5.1.2.4): Registration Accept with
//! a new 5G-GUTI, then Registration Complete.

use std::num::NonZeroU32;

use nas_models::{
	TlvError,
	message::NasRegistrationComplete,
	types::{FiveGmmCause, GmmCauseValue},
};
use nas_security::SecurityError;
use ngap_models::{
	Guami as NgapGuami,
	NgapPdu,
	PlmnIdentity,
	Snssai as NgapSnssai,
	Tac as NgapTac,
};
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
		SubscribedNssai,
		decode_nssai,
		encode_registration_accept,
		encode_tai_list,
		select_allowed_nssai,
	},
	error::{IntoNasReply, NasReply},
	interface::TransitionResult,
	retransmission::NasTimer,
	security::{SHT_INTEGRITY_CIPHERED, ngap_algorithm_bits},
};
use crate::{
	context::{GmmState, UeContext, app_context::get_global_app_context},
	ngap::engine::AsSecurity,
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

	#[error("No NAS security context for AS security")]
	NoSecurityContext,

	#[error("No S-NSSAI is requested or default, subscribed and served")]
	NoAllowedNssai,
}

impl RegistrationAcceptAbort {
	pub(crate) fn registration_reject_reply(&self) -> NasReply {
		let cause = match self {
			// Cause #12 (§5.5.1.2.5).
			Self::TrackingAreaNotAllowed => {
				FiveGmmCause::new(GmmCauseValue::TrackingAreaNotAllowed)
			}
			// Cause #62 (§5.5.1.2.5).
			Self::NoAllowedNssai => FiveGmmCause::new(GmmCauseValue::NoNetworkSlicesAvailable),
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
		&mut self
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
		// Without subscribed S-NSSAIs in the AM data, every served one counts
		// as subscribed and default.
		let subscribed = self.subscribed_nssai.clone().unwrap_or_else(|| SubscribedNssai {
			defaults: served_nssai.clone(),
			all: served_nssai.clone(),
		});
		let allowed_nssai = select_allowed_nssai(&served_nssai, &subscribed, &requested_nssai);
		if allowed_nssai.is_empty() {
			return Err(RegistrationAcceptAbort::NoAllowedNssai);
		}

		let guami = config.served_guami_list.first().clone();
		let ngap_guami: NgapGuami = convert(&guami);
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

		// TODO: get the access and mobility policy (Npcf_AMPolicyControl).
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
		self.allowed_nssai = allowed_nssai;

		// Without a request from the gNB the accept goes in a plain
		// Downlink NAS Transport; AS security is then set up later (e.g. with
		// the first PDU session).
		if !self.ue_context_requested || self.ran_ue_context_established {
			return Ok(self.downlink_nas_transport_pdu(protected));
		}
		let as_security = self.as_security()?;
		self.initial_context_setup_request_pdu(
			ngap_guami,
			&self.allowed_nssai,
			&as_security,
			protected,
		)
		.ok_or(RegistrationAcceptAbort::NoAllowedNssai)
	}

	/// K_gNB and the UE's security capabilities in NGAP form.
	fn as_security(&self) -> Result<AsSecurity, RegistrationAcceptAbort> {
		let kgnb = self
			.nas
			.security
			.as_ref()
			.ok_or(RegistrationAcceptAbort::NoSecurityContext)?
			.kgnb();
		let capability: Vec<u8> = self
			.nas
			.ue_security_capability
			.clone()
			.map(Into::into)
			.unwrap_or_default();
		let octet = |index: usize| capability.get(index).copied().unwrap_or(0);
		Ok(AsSecurity {
			kgnb,
			nr_encryption: ngap_algorithm_bits(octet(0)),
			nr_integrity: ngap_algorithm_bits(octet(1)),
			eutra_encryption: ngap_algorithm_bits(octet(2)),
			eutra_integrity: ngap_algorithm_bits(octet(3)),
		})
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
