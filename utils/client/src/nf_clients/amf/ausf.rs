//! Nausf_UEAuthentication client (TS 29.509 §5.2) used by the AMF/SEAF for
//! 5G AKA.

use std::sync::Arc;

use http::{Method, Request as HttpRequest, header::CONTENT_TYPE};
use oasbi::{
	ausf::types::{
		AuthenticationInfo,
		ConfirmationData,
		ConfirmationDataResponse,
		ResStar,
		UeAuthenticationCtx,
	},
	common::NfType,
	nrf::types::NfProfile,
};
use openapi_ausf::apis::ue_authentications::{
	Create5gAkaAuthenticationResultResponse,
	CreateUeAuthenticationResponse,
};
use openapi_nrf::models::{SearchResult, ServiceName};
use reqwest::Body;
use thiserror::Error;
use url::Url;

use super::super::{NFClient, NfClientController, NfClientError};
use crate::{GenericClientError, nrf_client::NrfClient};

const UE_AUTHENTICATIONS_PATH: &str = "/nausf-auth/v1/ue-authentications";

/// Selects the AUSF instance from NRF discovery results.
pub struct AusfController;

impl NfClientController for AusfController {
	const CLIENT_TYPE: NfType = NfType::Ausf;

	fn profile_selection(
		&self,
		search_result: SearchResult,
	) -> NfProfile {
		// TODO: select by priority/capacity/locality (TS 29.510 §6.2.3.2.3.1).
		search_result
			.nf_instances
			.into_iter()
			.next()
			.unwrap_or_default()
	}
}

pub struct AusfClient {
	client: NFClient<AusfController, { NfType::Amf }, { NfType::Ausf }>,
}

impl AusfClient {
	pub fn new(nrf_client: Arc<NrfClient>) -> Result<Self, NfClientError> {
		let client = NFClient::new(nrf_client, AusfController, vec![ServiceName::NausfAuth])?;
		Ok(Self { client })
	}

	/// Starts UE authentication (POST .../ue-authentications) and returns the
	/// authentication context with the 5G AKA vector and confirmation link.
	pub async fn create_ue_authentication(
		&self,
		info: &AuthenticationInfo,
	) -> Result<UeAuthenticationCtx, AusfError> {
		let request = json_request(Method::POST, UE_AUTHENTICATIONS_PATH, info)?;
		let (_, response) = self
			.client
			.request::<CreateUeAuthenticationResponse>(request)
			.await?;
		match response {
			CreateUeAuthenticationResponse::Status201 { body, .. } => {
				serde_json::from_str(&body).map_err(|e| AusfError::InvalidBody(e.to_string()))
			}
			CreateUeAuthenticationResponse::Status400(problem)
			| CreateUeAuthenticationResponse::Status403(problem)
			| CreateUeAuthenticationResponse::Status404(problem)
			| CreateUeAuthenticationResponse::Status500(problem)
			| CreateUeAuthenticationResponse::Status501(problem) => Err(AusfError::Problem {
				status: problem.status.map(|s| s as u16),
				cause: problem.cause.clone(),
				detail: problem.detail.clone(),
			}),
			CreateUeAuthenticationResponse::Status307 { location, .. }
			| CreateUeAuthenticationResponse::Status308 { location, .. } => {
				Err(AusfError::Redirect(location))
			}
		}
	}

	/// Confirms 5G AKA (PUT {link}/5g-aka-confirmation) with the UE's RES*.
	/// `confirmation_link` is the `5g-aka` link from the authentication
	/// context; only its path is used, discovery supplies the authority.
	pub async fn confirm_5g_aka(
		&self,
		confirmation_link: &str,
		res_star: ResStar,
	) -> Result<ConfirmationDataResponse, AusfError> {
		// The link may be absolute or a path; discovery supplies the authority.
		let path = match Url::parse(confirmation_link) {
			Ok(url) => url.path().to_owned(),
			Err(_) if confirmation_link.starts_with('/') => confirmation_link.to_owned(),
			Err(_) => return Err(AusfError::InvalidLink(confirmation_link.to_owned())),
		};
		let body = ConfirmationData {
			res_star,
			supported_features: None,
		};
		let request = json_request(Method::PUT, &path, &body)?;
		let (_, response) = self
			.client
			.request::<Create5gAkaAuthenticationResultResponse>(request)
			.await?;
		match response {
			Create5gAkaAuthenticationResultResponse::Status200(result) => Ok(result),
			Create5gAkaAuthenticationResultResponse::Status400(problem)
			| Create5gAkaAuthenticationResultResponse::Status500(problem) => Err(AusfError::Problem {
				status: problem.status.map(|s| s as u16),
				cause: problem.cause.clone(),
				detail: problem.detail.clone(),
			}),
			Create5gAkaAuthenticationResultResponse::Status307 { location, .. }
			| Create5gAkaAuthenticationResultResponse::Status308 { location, .. } => {
				Err(AusfError::Redirect(location))
			}
		}
	}
}

fn json_request<B: serde::Serialize>(
	method: Method,
	path: &str,
	body: &B,
) -> Result<HttpRequest<Body>, GenericClientError> {
	let body = serde_json::to_vec(body)?;
	Ok(HttpRequest::builder()
		.method(method)
		.uri(path)
		.header(CONTENT_TYPE, "application/json")
		.body(Body::from(body))?)
}

#[derive(Debug, Error)]
pub enum AusfError {
	#[error("AUSF request failed: {0}")]
	Client(#[from] GenericClientError),

	#[error("AUSF returned problem: status {status:?}, cause {cause:?}, detail {detail:?}")]
	Problem {
		status: Option<u16>,
		cause: Option<String>,
		detail: Option<String>,
	},

	#[error("AUSF redirected to {0}; redirects are not followed")]
	Redirect(String),

	#[error("AUSF response body is invalid: {0}")]
	InvalidBody(String),

	#[error("Invalid 5G AKA confirmation link: {0}")]
	InvalidLink(String),
}
