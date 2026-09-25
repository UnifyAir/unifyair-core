use bitvec::prelude::*;
use ngap_models::{
	AllowedNssai,
	AllowedNssaiItem,
	Cause,
	CauseNas,
	DownlinkNasTransport,
	EutrAencryptionAlgorithms,
	EutrAintegrityProtectionAlgorithms,
	Guami,
	InitialContextSetupRequest,
	NasPdu,
	NgapPdu,
	NrEncryptionAlgorithms,
	NrIntegrityProtectionAlgorithms,
	Sd,
	SecurityKey,
	Snssai,
	Sst,
	ToNgapPdu,
	UeContextReleaseCommand,
	UeNgapIDs,
	UeNgapIdPair,
	UeSecurityCapabilities,
};
use nonempty::NonEmpty;

use crate::{
	context::UeContext,
	nas::SNssai,
	ngap::engine::controller::{NgapWriteError, encode_and_write_ngap_pdu},
};

/// AS security inputs for an Initial Context Setup (TS 38.413 §8.3.1.2).
pub struct AsSecurity {
	/// K_gNB (TS 33.501 Annex A.9).
	pub kgnb: [u8; 32],
	/// NGAP algorithm bitmaps (first bit = algorithm 1) for NR ciphering,
	/// NR integrity, E-UTRA ciphering and E-UTRA integrity.
	pub nr_encryption: [u8; 2],
	pub nr_integrity: [u8; 2],
	pub eutra_encryption: [u8; 2],
	pub eutra_integrity: [u8; 2],
}

fn bits(bytes: &[u8]) -> BitVec<u8, Msb0> {
	BitVec::from_slice(bytes)
}

fn ngap_snssai(snssai: &SNssai) -> Snssai {
	Snssai {
		sst: Sst([snssai.sst]),
		sd: snssai.sd.map(Sd),
	}
}

impl UeContext {
	/// Wraps a NAS PDU for this UE in a Downlink NAS Transport (TS 38.413
	/// §8.6.2).
	pub fn downlink_nas_transport_pdu(
		&self,
		nas_pdu: Vec<u8>,
	) -> NgapPdu {
		DownlinkNasTransport {
			ran_ue_ngap_id: self.ran_ue_ngap_id,
			amf_ue_ngap_id: self.amf_ue_ngap_id,
			nas_pdu: NasPdu(nas_pdu),
			..Default::default()
		}
		.to_pdu()
	}

	pub async fn send_downlink_nas_transport(
		&self,
		nas_pdu: Vec<u8>,
	) -> Result<(), NgapWriteError> {
		let pdu = self.downlink_nas_transport_pdu(nas_pdu);
		encode_and_write_ngap_pdu(self.gnb_context.tnla_association.as_ref(), pdu).await
	}

	/// Builds an Initial Context Setup Request (TS 38.413 §8.3.1) that gives
	/// the gNB the UE's AS security context and carries `nas_pdu`. Returns
	/// `None` when `allowed_nssai` is empty, as the IE needs one entry.
	pub fn initial_context_setup_request_pdu(
		&self,
		guami: Guami,
		allowed_nssai: &[SNssai],
		security: &AsSecurity,
		nas_pdu: Vec<u8>,
	) -> Option<NgapPdu> {
		let allowed_nssai = NonEmpty::from_vec(
			allowed_nssai
				.iter()
				.map(|snssai| AllowedNssaiItem {
					snssai: ngap_snssai(snssai),
				})
				.collect(),
		)?;
		Some(
			InitialContextSetupRequest {
				amf_ue_ngap_id: self.amf_ue_ngap_id,
				ran_ue_ngap_id: self.ran_ue_ngap_id,
				guami,
				allowed_nssai: AllowedNssai(allowed_nssai),
				ue_security_capabilities: UeSecurityCapabilities {
					nr_encryption_algorithms: NrEncryptionAlgorithms(
						bits(&security.nr_encryption).into(),
					),
					nr_integrity_protection_algorithms: NrIntegrityProtectionAlgorithms(
						bits(&security.nr_integrity).into(),
					),
					eutr_aencryption_algorithms: EutrAencryptionAlgorithms(
						bits(&security.eutra_encryption).into(),
					),
					eutr_aintegrity_protection_algorithms: EutrAintegrityProtectionAlgorithms(
						bits(&security.eutra_integrity).into(),
					),
				},
				security_key: SecurityKey(bits(&security.kgnb).into()),
				nas_pdu: Some(NasPdu(nas_pdu)),
				..Default::default()
			}
			.to_pdu(),
		)
	}

	/// Asks the gNB to release this UE's N2 context and RRC connection
	/// (TS 38.413 §8.3.3). The context is removed once the gNB answers with
	/// UE Context Release Complete.
	pub async fn send_ue_context_release_command(
		&self,
		cause: CauseNas,
	) -> Result<(), NgapWriteError> {
		let command = UeContextReleaseCommand {
			ue_ngap_i_ds: UeNgapIDs::UeNgapIdPair(UeNgapIdPair {
				amf_ue_ngap_id: self.amf_ue_ngap_id,
				ran_ue_ngap_id: self.ran_ue_ngap_id,
			}),
			cause: Cause::Nas(cause),
		};
		encode_and_write_ngap_pdu(self.gnb_context.tnla_association.as_ref(), command.to_pdu())
			.await
	}
}
