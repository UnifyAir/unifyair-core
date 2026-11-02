use std::{num::NonZeroU32, sync::Arc};

use derive_new::new;
use ngap_models::{AmfUeNgapId, RanUeNgapId, RrcEstablishmentCause, Tai, UserLocationInformation};
use non_empty_string::NonEmptyString;

use super::{GmmState, GnbContext};
use crate::{
	nas::{NasContext, SNssai, SubscribedNssai},
	ngap::manager::Identifiable,
	utils::models::FiveGSTmsi,
};

#[derive(new)]
pub struct UeContext {
	pub ran_ue_ngap_id: RanUeNgapId,
	pub amf_ue_ngap_id: AmfUeNgapId,
	pub rrc_establishment_cause: RrcEstablishmentCause,
	pub gnb_context: Arc<GnbContext>,
	pub five_g_s_tmsi: Option<FiveGSTmsi>,

	/// 5GMM state; only changed by NAS handling, inside the UE's ContextQueue.
	#[new(default)]
	pub gmm_state: GmmState,
	#[new(default)]
	pub nas: NasContext,
	#[new(default)]
	pub tmsi: Option<NonZeroU32>,
	#[new(default)]
	pub guti: Option<NonEmptyString>,
	/// SUCI in SBI string form (`suci-0-...`, TS 29.503).
	#[new(default)]
	pub suci: Option<NonEmptyString>,
	/// SUPI returned by the AUSF after successful authentication.
	#[new(default)]
	pub supi: Option<NonEmptyString>,
	#[new(default)]
	pub pei: Option<NonEmptyString>,
	#[new(default)]
	pub mac_addr: Option<NonEmptyString>,
	#[new(default)]
	pub plmn_id: Option<NonEmptyString>,
	/// TAI of the UE's current cell, from the last NGAP user location.
	#[new(default)]
	pub tai: Option<Tai>,
	/// The gNB asked for a UE context in the Initial UE Message
	/// (UE Context Request IE, TS 38.413 §9.2.5.1).
	#[new(default)]
	pub ue_context_requested: bool,
	/// The gNB holds a UE context (Initial Context Setup succeeded).
	#[new(default)]
	pub ran_ue_context_established: bool,
	/// Subscribed S-NSSAIs from the UDM's AM data, if it lists any.
	#[new(default)]
	pub subscribed_nssai: Option<SubscribedNssai>,
	/// S-NSSAIs allowed in the last Registration Accept.
	#[new(default)]
	pub allowed_nssai: Vec<SNssai>,
}

impl std::fmt::Debug for UeContext {
	fn fmt(
		&self,
		f: &mut std::fmt::Formatter<'_>,
	) -> std::fmt::Result {
		f.debug_struct("UeContext")
			.field("ran_ue_ngap_id", &self.ran_ue_ngap_id)
			.field("amf_ue_ngap_id", &self.amf_ue_ngap_id)
			.field("rrc_establishment_cause", &self.rrc_establishment_cause)
			.field("gnb_context", &self.gnb_context)
			.field("five_g_s_tmsi", &self.five_g_s_tmsi)
			.field("gmm_state", &self.gmm_state)
			.field("tmsi", &self.tmsi)
			.field("guti", &self.guti)
			.field("suci", &self.suci)
			.field("supi", &self.supi)
			.field("pei", &self.pei)
			.field("mac_addr", &self.mac_addr)
			.field("plmn_id", &self.plmn_id)
			.field("tai", &self.tai)
			.field("ue_context_requested", &self.ue_context_requested)
			.field(
				"ran_ue_context_established",
				&self.ran_ue_context_established,
			)
			.field("subscribed_nssai", &self.subscribed_nssai)
			.field("allowed_nssai", &self.allowed_nssai)
			.finish()
	}
}

impl Identifiable for UeContext {
	type ID = RanUeNgapId;

	fn id(&self) -> &Self::ID {
		&self.ran_ue_ngap_id
	}
}

impl UeContext {
	/// Records the UE's TAI from an NGAP User Location Information IE.
	/// Only NR access carries a 5GS TAI the AMF uses today.
	pub fn update_location(
		&mut self,
		location: &UserLocationInformation,
	) {
		if let UserLocationInformation::UserLocationInformationNr(nr) = location {
			self.tai = Some(nr.tai.clone());
		}
	}
}
