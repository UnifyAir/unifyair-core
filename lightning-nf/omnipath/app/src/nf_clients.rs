//! Clients for the network functions the AMF calls, created at startup.

use std::sync::{Arc, OnceLock};

use client::{
	nf_clients::{NfClientError, amf::AusfClient},
	nrf_client::NrfClient,
};

static AUSF_CLIENT: OnceLock<Arc<AusfClient>> = OnceLock::new();

/// Creates the NF clients. Called once from `OmniPathApp::initialize`.
pub(crate) fn initialize(nrf_client: Arc<NrfClient>) -> Result<(), NfClientError> {
	let ausf = Arc::new(AusfClient::new(nrf_client)?);
	// A second initialization keeps the first client.
	let _ = AUSF_CLIENT.set(ausf);
	Ok(())
}

/// The AUSF client, or `None` before startup (e.g. in unit tests).
pub fn ausf_client() -> Option<Arc<AusfClient>> {
	AUSF_CLIENT.get().cloned()
}
