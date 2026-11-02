//! UDM steps of registration (TS 23.502 §4.2.2.2.2 step 14): register this
//! AMF for the UE (Nudm_UECM_Registration), then get its access and mobility
//! subscription data (Nudm_SDM_Get).

use std::{future::Future, str::FromStr};

use client::nf_clients::amf::UdmError;
use nas_models::types::{FiveGmmCause, GmmCauseValue};
use ngap_models::PlmnIdentity;
use oasbi::{
	common::{Pei, RatType, Snssai as SbiSnssai, UriScheme},
	udm::types::{AccessAndMobilitySubscriptionData, Amf3GppAccessRegistration, Uri},
};
use thiserror::Error;
use tracing::info;

use super::{
	codec::{SNssai, SubscribedNssai, sd_from_hex},
	error::NasReply,
};
use crate::{
	context::{UeContext, app_context::get_global_app_context},
	nf_clients::udm_client,
	utils::convert,
};

/// The UDM steps could not complete.
#[derive(Debug, Error)]
pub enum SubscriptionAbort {
	#[error("UDM client is not initialized")]
	NoUdmClient,

	#[error("No SUPI from authentication")]
	NoSupi,

	#[error("UDM request failed: {0}")]
	Udm(#[from] Box<UdmError>),

	#[error("UDM task failed: {0}")]
	TaskFailed(String),
}

impl SubscriptionAbort {
	pub(crate) fn registration_reject_reply(&self) -> NasReply {
		let cause = match self {
			// The UDM knows no such subscriber or refuses this AMF.
			Self::Udm(error) if matches!(error.status(), Some(403 | 404)) => {
				FiveGmmCause::new(GmmCauseValue::FiveGsServicesNotAllowed)
			}
			_ => FiveGmmCause::protocol_error_unspecified(),
		};
		NasReply::registration_reject(cause)
	}
}

/// Runs a UDM call on its own task, keeping the handler future `Sync`.
fn on_own_task<F, T>(call: F) -> impl Future<Output = Result<T, SubscriptionAbort>> + Send + Sync
where
	F: Future<Output = Result<T, UdmError>> + Send + 'static,
	T: Send + 'static,
{
	let handle = tokio::spawn(call);
	async move {
		handle
			.await
			.map_err(|e| SubscriptionAbort::TaskFailed(e.to_string()))?
			.map_err(|e| SubscriptionAbort::Udm(Box::new(e)))
	}
}

fn to_snssai(snssai: &SbiSnssai) -> Option<SNssai> {
	let sd = match &snssai.sd {
		Some(sd) => Some(sd_from_hex(sd)?),
		None => None,
	};
	Some(SNssai {
		sst: snssai.sst,
		sd,
	})
}

/// Subscribed S-NSSAIs from the AM data; `None` when it has none.
fn subscribed_nssai(am_data: &AccessAndMobilitySubscriptionData) -> Option<SubscribedNssai> {
	let nssai = am_data.nssai.as_ref()?.0.as_ref()?;
	let defaults: Vec<SNssai> = nssai
		.default_single_nssais
		.iter()
		.filter_map(to_snssai)
		.collect();
	let mut all = defaults.clone();
	for snssai in nssai.single_nssais.iter().filter_map(to_snssai) {
		if !all.contains(&snssai) {
			all.push(snssai);
		}
	}
	Some(SubscribedNssai { defaults, all })
}

impl UeContext {
	/// Registers this AMF with the UDM and stores the UE's subscribed
	/// S-NSSAIs.
	pub(crate) async fn register_with_udm(&mut self) -> Result<(), SubscriptionAbort> {
		let supi = self
			.supi
			.as_ref()
			.ok_or(SubscriptionAbort::NoSupi)?
			.to_string();
		let udm = udm_client().ok_or(SubscriptionAbort::NoUdmClient)?;

		let app_context = get_global_app_context().await;
		let config = app_context.get_config();
		let sbi = app_context.get_sbi_config();
		let scheme = match &sbi.scheme {
			UriScheme::Https => "https",
			_ => "http",
		};
		// TODO: serve Namf_Callback deregistration notifications at this URI.
		let dereg_callback_uri = Uri(format!(
			"{scheme}://{}:{}/namf-callback/v1/{supi}/dereg-notify",
			sbi.register_ip, sbi.port
		));
		let registration = Amf3GppAccessRegistration {
			amf_instance_id: config.nf_id,
			dereg_callback_uri,
			guami: config.served_guami_list.first().clone(),
			rat_type: RatType::Nr,
			initial_registration_ind: Some(true),
			pei: self
				.pei
				.as_ref()
				.and_then(|pei| Pei::from_str(pei.as_str()).ok()),
			..Default::default()
		};
		// Serving PLMN: the configured PLMN of the UE's cell, else the first.
		let serving_plmn = config
			.plmn_support_list
			.iter()
			.find(|item| {
				self.tai.as_ref().is_some_and(|tai| {
					convert::<_, PlmnIdentity>(&item.plmn_id).0 == tai.plmn_identity.0
				})
			})
			.unwrap_or(config.plmn_support_list.first())
			.plmn_id
			.clone();
		drop(sbi);
		drop(config);

		let client = udm.clone();
		let registration_supi = supi.clone();
		on_own_task(async move {
			client
				.register_amf_3gpp_access(&registration_supi, &registration)
				.await
		})
		.await?;

		let am_supi = supi.clone();
		let am_data =
			on_own_task(async move { udm.get_am_data(&am_supi, &serving_plmn).await }).await?;
		// TODO: Nudm_SDM_Get smf-select-data / UE context in SMF data, and
		// Nudm_SDM_Subscribe for subscription changes.
		self.subscribed_nssai = subscribed_nssai(&am_data);
		info!(
			ran_ue_ngap_id = self.ran_ue_ngap_id.0,
			supi,
			subscribed_nssai = ?self.subscribed_nssai,
			diagnostic = "Registered with UDM"
		);
		Ok(())
	}
}
