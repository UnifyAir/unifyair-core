//! 5G AKA from the AMF/SEAF side (TS 33.501 §6.1.3.2, TS 24.501 §5.4.1.3).
//!
//! 1. Registration triggers [`UeContext::start_authentication`]: request an
//!    authentication vector from the AUSF and send Authentication Request.
//! 2. The UE's Authentication Response carries RES*. The AMF checks HRES*
//!    against HXRES*, then has the AUSF confirm RES*, which yields the SUPI
//!    and K_SEAF.

use std::{future::Future, str::FromStr};

use client::nf_clients::amf::AusfError;
use nas_models::{
	TlvError,
	message::{NasAuthenticationFailure, NasAuthenticationResponse},
	types::{FiveGmmCause, GmmCauseValue},
};
use ngap_models::NgapPdu;
use non_empty_string::NonEmptyString;
use oasbi::{
	ausf::types::{
		AuthResult,
		AuthType,
		AuthenticationInfo,
		ResStar,
		Auts,
		Rand,
		ResStarInner,
		ResynchronizationInfo,
		ServingNetworkName,
		UeAuthenticationCtx5gAuthData,
	},
	common::{LinksValueSchema, SupiOrSuci},
};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tracing::{error, info, warn};

use super::{
	InvalidStateTransition,
	NasMessageHandle,
	codec::{encode_authentication_reject, encode_authentication_request},
	error::{IntoNasReply, NasReply},
	identity::serving_network_name,
	interface::TransitionResult,
	nas_context::PendingAuthentication,
	retransmission::NasTimer,
	security::SHT_PLAIN,
	security_mode::SecurityModeAbort,
};
use crate::{
	context::{GmmState, UeContext, app_context::get_global_app_context},
	nf_clients::ausf_client,
};

/// Link relation of the 5G AKA confirmation resource (TS 29.509 §6.1.6.2.3).
const LINK_5G_AKA: &str = "5g-aka";
/// ngKSI values 0..=6 are usable; 7 means "no key available" (§9.11.3.32).
const NGKSI_COUNT: u8 = 7;
/// 5GMM cause #21 "Synch failure" (§9.11.3.2).
const CAUSE_SYNCH_FAILURE: u8 = 0x15;
/// AUTS length in the Authentication failure parameter (§9.11.3.14).
const AUTS_LEN: usize = 14;

/// HRES* = 128 least significant bits of SHA-256(RAND || RES*)
/// (TS 33.501 Annex A.5).
pub(crate) fn hres_star(
	rand: &[u8; 16],
	res_star: &[u8; 16],
) -> [u8; 16] {
	let digest = Sha256::new().chain_update(rand).chain_update(res_star).finalize();
	let mut out = [0u8; 16];
	out.copy_from_slice(&digest[16..]);
	out
}

fn decode_hex<const N: usize>(hex: &str) -> Option<[u8; N]> {
	if hex.len() != N * 2 {
		return None;
	}
	let mut out = [0u8; N];
	faster_hex::hex_decode(hex.as_bytes(), &mut out).ok()?;
	Some(out)
}

fn encode_hex(bytes: &[u8]) -> String {
	faster_hex::hex_string(bytes)
}

/// Runs an AUSF call on its own task. Handler futures must be `Sync` (they
/// run in the UE's `ContextQueue`), HTTP client futures are not; the
/// `JoinHandle` is.
///
/// Spawns eagerly so the returned future never holds `call` itself.
fn on_own_task<F, T>(call: F) -> impl Future<Output = Result<T, AuthenticationAbort>> + Send + Sync
where
	F: Future<Output = Result<T, AusfError>> + Send + 'static,
	T: Send + 'static,
{
	let handle = tokio::spawn(call);
	async move {
		handle
			.await
			.map_err(|e| AuthenticationAbort::TaskFailed(e.to_string()))?
			.map_err(|e| AuthenticationAbort::Ausf(Box::new(e)))
	}
}

/// Authentication could not run for reasons other than the UE failing it.
#[derive(Debug, Error)]
pub enum AuthenticationAbort {
	#[error("No SUCI available to authenticate the UE")]
	NoSuci,

	#[error("AUSF client is not initialized")]
	NoAusfClient,

	#[error("Invalid serving network name: {0}")]
	InvalidServingNetworkName(String),

	#[error("Invalid SUCI for the SBI: {0}")]
	InvalidSuci(String),

	#[error("AUSF error: {0}")]
	Ausf(#[source] Box<AusfError>),

	#[error("AUSF task failed: {0}")]
	TaskFailed(String),

	#[error("Unsupported authentication method from AUSF: {0:?}")]
	UnsupportedAuthType(AuthType),

	#[error("Malformed authentication vector from AUSF: {0}")]
	MalformedVector(&'static str),

	#[error("Failed to encode NAS message: {0}")]
	Encode(#[from] TlvError),
}

impl AuthenticationAbort {
	/// Registration Reject sent when authentication cannot run.
	pub(crate) fn registration_reject_reply(&self) -> NasReply {
		let cause = match self {
			// §5.5.1.2.5 cause #9: the UE deletes its 5G-GUTI and registers
			// again with a SUCI, which this AMF can authenticate.
			AuthenticationAbort::NoSuci => {
				FiveGmmCause::new(GmmCauseValue::UeIdentityCannotBeDerivedByNetwork)
			}
			_ => FiveGmmCause::protocol_error_unspecified(),
		};
		NasReply::registration_reject(cause)
	}
}

impl UeContext {
	/// Starts 5G AKA: obtains a vector from the AUSF and returns the Downlink
	/// NAS Transport carrying the Authentication Request. With
	/// `resynchronization` (RAND + AUTS after a synch failure) the AUSF
	/// resynchronizes SQN with the UDM first (TS 33.501 §6.1.3.3.2).
	pub(crate) async fn start_authentication(
		&mut self,
		resynchronization: Option<ResynchronizationInfo>,
	) -> Result<NgapPdu, AuthenticationAbort> {
		let after_resync = resynchronization.is_some();
		let suci = self
			.suci
			.as_ref()
			.ok_or(AuthenticationAbort::NoSuci)?
			.to_string();
		let ausf = ausf_client().ok_or(AuthenticationAbort::NoAusfClient)?;

		// TODO: use the PLMN of the UE's serving cell (TAI) once tracked.
		let app_context = get_global_app_context().await;
		let plmn = app_context.get_config().plmn_support_list.first().plmn_id.clone();
		let snn = serving_network_name(&plmn.mcc.to_string(), &plmn.mnc.to_string());

		let info = AuthenticationInfo {
			supi_or_suci: SupiOrSuci::from_str(&suci)
				.map_err(|_| AuthenticationAbort::InvalidSuci(suci.clone()))?,
			serving_network_name: ServingNetworkName::from_str(&snn)
				.map_err(|_| AuthenticationAbort::InvalidServingNetworkName(snn.clone()))?,
			resynchronization_info: resynchronization,
			..Default::default()
		};
		let auth_ctx =
			on_own_task(async move { ausf.create_ue_authentication(&info).await }).await?;

		if auth_ctx.auth_type != AuthType::FiveGAka {
			// TODO: EAP-AKA' (TS 33.501 §6.1.3.1).
			return Err(AuthenticationAbort::UnsupportedAuthType(auth_ctx.auth_type));
		}
		let UeAuthenticationCtx5gAuthData::Av5gAka(vector) = &auth_ctx.five_g_auth_data else {
			return Err(AuthenticationAbort::MalformedVector("5G AKA without Av5gAka"));
		};
		let rand: [u8; 16] =
			decode_hex(&vector.rand).ok_or(AuthenticationAbort::MalformedVector("RAND"))?;
		let autn: [u8; 16] =
			decode_hex(&vector.autn).ok_or(AuthenticationAbort::MalformedVector("AUTN"))?;
		let hxres_star: [u8; 16] = decode_hex(&vector.hxres_star)
			.ok_or(AuthenticationAbort::MalformedVector("HXRES*"))?;
		let confirmation_link = match auth_ctx.links.get(LINK_5G_AKA) {
			Some(LinksValueSchema::Variant1(link)) => link.href.clone(),
			Some(LinksValueSchema::Variant0(links)) => {
				links.first().and_then(|link| link.href.clone())
			}
			None => None,
		}
		.map(|href| http::Uri::from(href).to_string())
		.ok_or(AuthenticationAbort::MalformedVector("missing 5g-aka link"))?;

		let ngksi = self.nas.ngksi.map_or(0, |k| (k + 1) % NGKSI_COUNT);
		let nas_pdu = encode_authentication_request(ngksi, rand, autn)?;

		self.start_nas_timer(NasTimer::T3560, nas_pdu.clone(), SHT_PLAIN);
		self.nas.ngksi = Some(ngksi);
		self.nas.pending_authentication = Some(PendingAuthentication {
			rand,
			hxres_star,
			confirmation_link,
			after_resync,
		});
		info!(
			ran_ue_ngap_id = self.ran_ue_ngap_id.0,
			ngksi,
			diagnostic = "Sending Authentication Request"
		);
		Ok(self.downlink_nas_transport_pdu(nas_pdu))
	}
}

// --- Authentication Response -------------------------------------------------

#[derive(Debug, Error)]
pub enum AuthenticationResponseError {
	#[error(transparent)]
	InvalidState(#[from] InvalidStateTransition<NasAuthenticationResponse>),

	#[error(transparent)]
	Tlv(#[from] TlvError),

	/// The UE failed authentication (§5.4.1.3.5): Authentication Reject.
	#[error("Authentication failed: {0}")]
	Failed(&'static str),

	/// Authentication could not be completed on the network side.
	#[error(transparent)]
	Aborted(#[from] AuthenticationAbort),

	/// Authentication succeeded but security mode control could not start.
	#[error(transparent)]
	SecurityMode(#[from] SecurityModeAbort),
}

impl IntoNasReply for AuthenticationResponseError {
	fn into_nas_reply(self) -> NasReply {
		match self {
			Self::InvalidState(_) => {
				NasReply::Status(FiveGmmCause::message_type_not_compatible_with_protocol_state())
			}
			Self::Tlv(_) => NasReply::Status(FiveGmmCause::semantically_incorrect_message()),
			Self::Failed(_) => match encode_authentication_reject() {
				// §5.4.1.3.5: the network releases the connection after
				// Authentication Reject.
				Ok(nas_pdu) => NasReply::Reply {
					nas_pdu,
					next_state: GmmState::Deregistered,
					release_connection: true,
				},
				Err(err) => {
					error!(diagnostic = "Failed to encode Authentication Reject", error = ?err);
					NasReply::Drop
				}
			},
			Self::Aborted(abort) => abort.registration_reject_reply(),
			Self::SecurityMode(abort) => abort.registration_reject_reply(),
		}
	}
}

impl NasMessageHandle<NasAuthenticationResponse> for UeContext {
	type Error = AuthenticationResponseError;

	async fn state_transition_unauthenticated(
		&mut self,
		req: NasAuthenticationResponse,
	) -> TransitionResult<Self::Error> {
		self.stop_nas_timer();
		let Some(pending) = self.nas.pending_authentication.take() else {
			return Err(InvalidStateTransition::new(GmmState::Unauthenticated, req).into());
		};
		// TODO: EAP-AKA' responses carry an EAP message instead.
		let res_star: Vec<u8> = req
			.nas_authentication_response_parameter
			.ok_or(AuthenticationResponseError::Failed("no RES* in Authentication Response"))?
			.into();
		let res_star: [u8; 16] = res_star
			.try_into()
			.map_err(|_| AuthenticationResponseError::Failed("RES* is not 16 bytes"))?;

		// TS 33.501 §6.1.3.2 step 10: compare HRES* with HXRES*.
		if hres_star(&pending.rand, &res_star) != pending.hxres_star {
			return Err(AuthenticationResponseError::Failed("HRES* does not match HXRES*"));
		}

		let ausf = ausf_client().ok_or(AuthenticationAbort::NoAusfClient)?;
		let res_star = ResStar(Some(
			ResStarInner::from_str(&encode_hex(&res_star))
				.map_err(|_| AuthenticationResponseError::Failed("RES* not encodable"))?,
		));
		let link = pending.confirmation_link;
		let confirmation =
			on_own_task(async move { ausf.confirm_5g_aka(&link, res_star).await }).await?;

		if confirmation.auth_result != AuthResult::AuthenticationSuccess {
			return Err(AuthenticationResponseError::Failed("AUSF rejected RES*"));
		}
		let kseaf: [u8; 32] = confirmation
			.kseaf
			.as_deref()
			.and_then(|k| decode_hex(k))
			.ok_or(AuthenticationAbort::MalformedVector("K_SEAF"))?;
		self.supi = confirmation
			.supi
			.as_deref()
			.and_then(|supi| NonEmptyString::new(supi.to_string()).ok());
		self.nas.kseaf = Some(kseaf);

		info!(
			ran_ue_ngap_id = self.ran_ue_ngap_id.0,
			supi = self.supi.as_ref().map(|s| s.as_str()),
			diagnostic = "5G AKA succeeded"
		);
		let security_mode_command = self.start_security_mode().await?;
		Ok((GmmState::Authenticated, Some(security_mode_command)))
	}
}

// --- Authentication Failure --------------------------------------------------

#[derive(Debug, Error)]
pub enum AuthenticationFailureError {
	#[error(transparent)]
	InvalidState(#[from] InvalidStateTransition<NasAuthenticationFailure>),

	#[error(transparent)]
	Tlv(#[from] TlvError),

	#[error("UE reported authentication failure, cause {0}")]
	UeFailure(u8),

	#[error(transparent)]
	Aborted(#[from] AuthenticationAbort),
}

impl IntoNasReply for AuthenticationFailureError {
	fn into_nas_reply(self) -> NasReply {
		match self {
			Self::InvalidState(_) => {
				NasReply::Status(FiveGmmCause::message_type_not_compatible_with_protocol_state())
			}
			Self::Tlv(_) => NasReply::Status(FiveGmmCause::semantically_incorrect_message()),
			// Not Authentication Reject: that would make the UE treat its USIM
			// as invalid, but here the UE rejected the network.
			Self::UeFailure(_) => {
				NasReply::registration_reject(FiveGmmCause::protocol_error_unspecified())
			}
			Self::Aborted(abort) => abort.registration_reject_reply(),
		}
	}
}

impl NasMessageHandle<NasAuthenticationFailure> for UeContext {
	type Error = AuthenticationFailureError;

	async fn state_transition_unauthenticated(
		&mut self,
		req: NasAuthenticationFailure,
	) -> TransitionResult<Self::Error> {
		self.stop_nas_timer();
		let pending = self.nas.pending_authentication.take();
		let cause = req.nas_5gmm_cause.get_raw_cause_value();

		// §5.4.1.3.7 (d): on synch failure, resynchronize once via the AUSF
		// with RAND and AUTS, then authenticate again.
		let auts = req
			.nas_authentication_failure_parameter
			.map(Vec::<u8>::from)
			.filter(|auts| auts.len() == AUTS_LEN);
		if let (CAUSE_SYNCH_FAILURE, Some(pending), Some(auts)) = (cause, &pending, auts) {
			if !pending.after_resync {
				info!(
					ran_ue_ngap_id = self.ran_ue_ngap_id.0,
					diagnostic = "Synch failure, resynchronizing with the AUSF"
				);
				let resynchronization = ResynchronizationInfo {
					rand: Rand::from_str(&encode_hex(&pending.rand))
						.map_err(|_| AuthenticationAbort::MalformedVector("RAND"))?,
					auts: Auts::from_str(&encode_hex(&auts))
						.map_err(|_| AuthenticationAbort::MalformedVector("AUTS"))?,
				};
				let request = self.start_authentication(Some(resynchronization)).await?;
				return Ok((GmmState::Unauthenticated, Some(request)));
			}
		}

		// TODO: cause #20/#26 may run the Identification procedure first.
		warn!(
			ran_ue_ngap_id = self.ran_ue_ngap_id.0,
			cause,
			diagnostic = "Authentication Failure from UE"
		);
		Err(AuthenticationFailureError::UeFailure(cause))
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn hres_star_is_low_128_bits_of_sha256() {
		let rand = [0xAA; 16];
		let res_star = [0x55; 16];
		let mut input = Vec::new();
		input.extend_from_slice(&rand);
		input.extend_from_slice(&res_star);
		let full = Sha256::digest(&input);
		assert_eq!(hres_star(&rand, &res_star), full[16..]);
	}

	#[test]
	fn decode_hex_checks_length() {
		assert_eq!(decode_hex::<2>("0aFF"), Some([0x0A, 0xFF]));
		assert_eq!(decode_hex::<2>("0aF"), None);
		assert_eq!(decode_hex::<2>("zzzz"), None);
	}
}
