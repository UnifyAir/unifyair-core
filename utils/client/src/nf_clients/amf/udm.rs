//! UDM clients the AMF uses during registration: Nudm_UECM (TS 29.503
//! §5.3.2.2.2, AMF registration for 3GPP access) and Nudm_SDM (§5.2.2.2.4,
//! access and mobility subscription data).

use std::sync::Arc;

use http::{Method, Request as HttpRequest, header::CONTENT_TYPE};
use oasbi::{
	common::{NfType, PlmnId},
	nrf::types::NfProfile,
	udm::types::{AccessAndMobilitySubscriptionData, Amf3GppAccessRegistration},
};
use openapi_nrf::models::{SearchResult, ServiceName};
use openapi_udm::apis::{
	access_and_mobility_subscription_data_retrieval::GetAmDataResponse,
	amf_registration_for3_gpp_access::Call3GppRegistrationResponse,
};
use reqwest::Body;
use thiserror::Error;
use url::form_urlencoded;

use super::super::{NFClient, NfClientController, NfClientError};
use crate::{GenericClientError, nrf_client::NrfClient};

/// Selects the UDM instance from NRF discovery results.
pub struct UdmController;

impl NfClientController for UdmController {
	const CLIENT_TYPE: NfType = NfType::Udm;

	fn profile_selection(
		&self,
		search_result: SearchResult,
	) -> NfProfile {
		// TODO: select by priority/capacity/locality and the SUPI range.
		search_result
			.nf_instances
			.into_iter()
			.next()
			.unwrap_or_default()
	}
}

type UdmNfClient = NFClient<UdmController, { NfType::Amf }, { NfType::Udm }>;

/// One client per service, so each request goes to that service's URL.
pub struct UdmClient {
	uecm: UdmNfClient,
	sdm: UdmNfClient,
}

impl UdmClient {
	pub fn new(nrf_client: Arc<NrfClient>) -> Result<Self, NfClientError> {
		Ok(Self {
			uecm: NFClient::new(
				nrf_client.clone(),
				UdmController,
				vec![ServiceName::NudmUecm],
			)?,
			sdm: NFClient::new(nrf_client, UdmController, vec![ServiceName::NudmSdm])?,
		})
	}

	/// Registers this AMF as serving the UE over 3GPP access
	/// (PUT /nudm-uecm/v1/{ueId}/registrations/amf-3gpp-access).
	pub async fn register_amf_3gpp_access(
		&self,
		supi: &str,
		registration: &Amf3GppAccessRegistration,
	) -> Result<(), UdmError> {
		let path = format!(
			"/nudm-uecm/v1/{}/registrations/amf-3gpp-access",
			path_segment(supi)
		);
		let body = serde_json::to_vec(registration).map_err(GenericClientError::from)?;
		let request = HttpRequest::builder()
			.method(Method::PUT)
			.uri(path)
			.header(CONTENT_TYPE, "application/json")
			.body(Body::from(body))
			.map_err(GenericClientError::from)?;
		let (_, response) = self
			.uecm
			.request::<Call3GppRegistrationResponse>(request)
			.await?;
		match response {
			Call3GppRegistrationResponse::Status200(_)
			| Call3GppRegistrationResponse::Status201 { .. }
			| Call3GppRegistrationResponse::Status204 => Ok(()),
			Call3GppRegistrationResponse::Status400(problem)
			| Call3GppRegistrationResponse::Status403(problem)
			| Call3GppRegistrationResponse::Status404(problem)
			| Call3GppRegistrationResponse::Status500(problem)
			| Call3GppRegistrationResponse::Status503(problem) => Err(UdmError::problem(&problem)),
			Call3GppRegistrationResponse::Statusdefault => Err(UdmError::UnexpectedStatus),
		}
	}

	/// Gets the UE's access and mobility subscription data
	/// (GET /nudm-sdm/v2/{supi}/am-data?plmn-id=...). `plmn_id` is the
	/// serving PLMN.
	pub async fn get_am_data(
		&self,
		supi: &str,
		plmn_id: &PlmnId,
	) -> Result<AccessAndMobilitySubscriptionData, UdmError> {
		let plmn_id = serde_json::to_string(plmn_id).map_err(GenericClientError::from)?;
		let path = format!(
			"/nudm-sdm/v2/{}/am-data?plmn-id={}",
			path_segment(supi),
			form_urlencoded::byte_serialize(plmn_id.as_bytes()).collect::<String>()
		);
		let request = HttpRequest::builder()
			.method(Method::GET)
			.uri(path)
			.body(Body::default())
			.map_err(GenericClientError::from)?;
		let (_, response) = self.sdm.request::<GetAmDataResponse>(request).await?;
		match response {
			GetAmDataResponse::Status200 { body, .. } => Ok(body),
			GetAmDataResponse::Status400(problem)
			| GetAmDataResponse::Status404(problem)
			| GetAmDataResponse::Status500(problem)
			| GetAmDataResponse::Status503(problem) => Err(UdmError::problem(&problem)),
			GetAmDataResponse::Statusdefault => Err(UdmError::UnexpectedStatus),
		}
	}
}

/// Percent-encodes a value used as one path segment.
fn path_segment(value: &str) -> String {
	form_urlencoded::byte_serialize(value.as_bytes()).collect()
}

#[derive(Debug, Error)]
pub enum UdmError {
	#[error("UDM request failed: {0}")]
	Client(#[from] GenericClientError),

	#[error("UDM returned problem: status {status:?}, cause {cause:?}, detail {detail:?}")]
	Problem {
		status: Option<u16>,
		cause: Option<String>,
		detail: Option<String>,
	},

	#[error("UDM answered with an unexpected status")]
	UnexpectedStatus,
}

impl UdmError {
	fn problem(problem: &oasbi::udm::types::ProblemDetails) -> Self {
		Self::Problem {
			status: problem.status.map(|s| s as u16),
			cause: problem.cause.clone(),
			detail: problem.detail.clone(),
		}
	}

	/// HTTP status of a problem answer, if this is one.
	pub fn status(&self) -> Option<u16> {
		match self {
			Self::Problem { status, .. } => *status,
			_ => None,
		}
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn path_segment_keeps_supi_and_escapes_reserved() {
		assert_eq!(path_segment("imsi-001010000000001"), "imsi-001010000000001");
		assert_eq!(path_segment("a/b?c"), "a%2Fb%3Fc");
	}
}
