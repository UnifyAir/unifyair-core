//! NAS header checks and encoding helpers (TS 24.501 §9).

use bytes::BytesMut;
use nas_models::{
	TlvEncode,
	TlvError,
	message::{Nas5gmmStatus, NasRegistrationReject},
	types::{FiveGmmCause, SecurityHeaderType, SecurityType},
};
use thiserror::Error;

/// Extended protocol discriminator for 5GS mobility management (§9.2).
pub(crate) const EPD_5GMM: u8 = 0x7E;

/// Minimum plain 5GMM header: EPD, security header type, message type.
const PLAIN_5GMM_HEADER_LEN: usize = 3;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum NasHeaderError {
	#[error("NAS PDU too short: {0} bytes")]
	TooShort(usize),

	#[error("Not a 5GMM message: extended protocol discriminator {0:#04x}")]
	NotGmm(u8),

	#[error("Security protected NAS message (security header type {0}) is not supported yet")]
	SecurityProtected(u8),
}

/// Checks that `pdu` is a plain (not security protected) 5GMM message, the
/// only form the GMM parser understands today.
pub(crate) fn check_plain_5gmm(pdu: &[u8]) -> Result<(), NasHeaderError> {
	if pdu.len() < PLAIN_5GMM_HEADER_LEN {
		return Err(NasHeaderError::TooShort(pdu.len()));
	}
	if pdu[0] != EPD_5GMM {
		return Err(NasHeaderError::NotGmm(pdu[0]));
	}
	// Octet 2: spare half octet (bits 5-8) | security header type (bits 1-4).
	let security_header_type = pdu[1] & 0x0F;
	if security_header_type != SecurityType::PlainNasMessage as u8 {
		return Err(NasHeaderError::SecurityProtected(security_header_type));
	}
	Ok(())
}

fn plain_header() -> SecurityHeaderType {
	SecurityHeaderType::new(SecurityType::PlainNasMessage)
}

pub(crate) fn encode_nas<T: TlvEncode>(message: &T) -> Result<Vec<u8>, TlvError> {
	let mut buffer = BytesMut::new();
	message.encode(&mut buffer)?;
	Ok(buffer.to_vec())
}

/// Encodes a plain 5GMM STATUS message (§8.2.29).
pub(crate) fn encode_5gmm_status(cause: FiveGmmCause) -> Result<Vec<u8>, TlvError> {
	encode_nas(&Nas5gmmStatus::new(plain_header(), cause))
}

/// Encodes a plain Registration Reject (§8.2.9).
pub(crate) fn encode_registration_reject(cause: FiveGmmCause) -> Result<Vec<u8>, TlvError> {
	encode_nas(&NasRegistrationReject::new(plain_header(), cause))
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn accepts_plain_5gmm() {
		assert_eq!(check_plain_5gmm(&[0x7E, 0x00, 0x41]), Ok(()));
		// Spare half octet bits must not affect the check.
		assert_eq!(check_plain_5gmm(&[0x7E, 0xF0, 0x41]), Ok(()));
	}

	#[test]
	fn rejects_short_non_gmm_and_protected() {
		assert_eq!(check_plain_5gmm(&[0x7E, 0x00]), Err(NasHeaderError::TooShort(2)));
		// 0x2E: 5GS session management EPD.
		assert_eq!(
			check_plain_5gmm(&[0x2E, 0x00, 0xC1]),
			Err(NasHeaderError::NotGmm(0x2E))
		);
		assert_eq!(
			check_plain_5gmm(&[0x7E, 0x02, 0, 0, 0, 0, 0]),
			Err(NasHeaderError::SecurityProtected(2))
		);
	}

	#[test]
	fn encodes_5gmm_status() {
		let bytes = encode_5gmm_status(FiveGmmCause::message_type_non_existent_or_not_implemented())
			.unwrap();
		// EPD, plain header, message type 0x64 (5GMM STATUS), cause #97.
		assert_eq!(bytes, vec![0x7E, 0x00, 0x64, 0x61]);
	}

	#[test]
	fn encodes_registration_reject() {
		let bytes = encode_registration_reject(FiveGmmCause::protocol_error_unspecified()).unwrap();
		// EPD, plain header, message type 0x44 (Registration Reject), cause #111.
		assert_eq!(bytes, vec![0x7E, 0x00, 0x44, 0x6F]);
	}
}
