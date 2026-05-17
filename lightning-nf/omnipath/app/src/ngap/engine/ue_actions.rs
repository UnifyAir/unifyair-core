use ngap_models::{
	Cause,
	CauseNas,
	DownlinkNasTransport,
	NasPdu,
	NgapPdu,
	ToNgapPdu,
	UeContextReleaseCommand,
	UeNgapIDs,
	UeNgapIdPair,
};

use crate::{
	context::UeContext,
	ngap::engine::controller::{NgapWriteError, encode_and_write_ngap_pdu},
};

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
