//! Clients for the network functions the AMF calls, created at startup.

use std::sync::{Arc, OnceLock};

use client::{
	nf_clients::{
		NfClientError,
		amf::{AusfClient, UdmClient},
	},
	nrf_client::NrfClient,
};

static AUSF_CLIENT: OnceLock<Arc<AusfClient>> = OnceLock::new();
static UDM_CLIENT: OnceLock<Arc<UdmClient>> = OnceLock::new();

/// Creates the NF clients. Called once from `OmniPathApp::initialize`.
pub(crate) fn initialize(nrf_client: Arc<NrfClient>) -> Result<(), NfClientError> {
	let ausf = Arc::new(AusfClient::new(nrf_client.clone())?);
	let udm = Arc::new(UdmClient::new(nrf_client)?);
	// A second initialization keeps the first clients.
	let _ = AUSF_CLIENT.set(ausf);
	let _ = UDM_CLIENT.set(udm);
	Ok(())
}

/// The AUSF client, or `None` before startup (e.g. in unit tests).
pub fn ausf_client() -> Option<Arc<AusfClient>> {
	AUSF_CLIENT.get().cloned()
}

/// The UDM client, or `None` before startup (e.g. in unit tests).
pub fn udm_client() -> Option<Arc<UdmClient>> {
	UDM_CLIENT.get().cloned()
}
