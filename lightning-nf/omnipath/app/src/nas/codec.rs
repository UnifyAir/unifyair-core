//! NAS header checks and encoding helpers (TS 24.501 §9).

use bytes::BytesMut;
use nas_models::{
	TlvEncode,
	TlvError,
	message::{
		Nas5gmmStatus,
		NasAuthenticationReject,
		NasAuthenticationRequest,
		NasRegistrationReject,
		NasSecurityModeCommand,
	},
	types::{
		Abba,
		AuthenticationParameterAutn,
		AuthenticationParameterRand,
		FiveGmmCause,
		ImeisvRequest,
		KeySetIdentifier,
		NasKeySetIdentifierValue,
		SecurityContextType,
		SecurityAlgorithms,
		SecurityHeaderType,
		SecurityType,
		UeSecurityCapability,
	},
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

/// ABBA for 5G AKA (TS 33.501 Annex A.7.1): 0x0000.
pub(crate) const ABBA_DEFAULT: [u8; 2] = [0x00, 0x00];

/// Encodes a plain Authentication Request for 5G AKA (§8.2.1).
pub(crate) fn encode_authentication_request(
	ngksi: u8,
	rand: [u8; 16],
	autn: [u8; 16],
) -> Result<Vec<u8>, TlvError> {
	let ngksi = KeySetIdentifier::new(
		SecurityContextType::NativeSecurityContext,
		NasKeySetIdentifierValue::KeyAvailable(ngksi),
	);
	let request = NasAuthenticationRequest::new(plain_header(), ngksi, Abba(ABBA_DEFAULT.to_vec()))
	.with_nas_authentication_parameter_rand(AuthenticationParameterRand::from(rand.to_vec()))
	.with_nas_authentication_parameter_autn(AuthenticationParameterAutn::from(autn.to_vec()));
	encode_nas(&request)
}

/// Encodes a plain Authentication Reject (§8.2.5).
pub(crate) fn encode_authentication_reject() -> Result<Vec<u8>, TlvError> {
	encode_nas(&NasAuthenticationReject::new(plain_header()))
}

/// IMEISV request value "IMEISV requested" (§9.11.3.28).
const IMEISV_REQUESTED: u8 = 0b001;

/// Encodes a plain Security Mode Command (§8.2.25); the caller protects it
/// with the new NAS security context.
pub(crate) fn encode_security_mode_command(
	ciphering_id: u8,
	integrity_id: u8,
	ngksi: u8,
	replayed_ue_security_capability: UeSecurityCapability,
	request_imeisv: bool,
) -> Result<Vec<u8>, TlvError> {
	// §9.11.3.34: ciphering algorithm in bits 8-5, integrity in bits 4-1.
	let algorithms = SecurityAlgorithms::from((ciphering_id << 4) | (integrity_id & 0x0F));
	let ngksi = KeySetIdentifier::new(
		SecurityContextType::NativeSecurityContext,
		NasKeySetIdentifierValue::KeyAvailable(ngksi),
	);
	let mut command =
		NasSecurityModeCommand::new(plain_header(), algorithms, ngksi, replayed_ue_security_capability);
	if request_imeisv {
		command = command.with_nas_imeisv_request(ImeisvRequest::from(IMEISV_REQUESTED));
	}
	encode_nas(&command)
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
	fn encodes_authentication_request() {
		let rand = [0x11; 16];
		let autn = [0x22; 16];
		let bytes = encode_authentication_request(3, rand, autn).unwrap();
		let mut expected = vec![
			0x7E, 0x00, 0x56, // EPD, plain, Authentication Request
			0x03, // spare half octet | ngKSI (native, 3)
			0x02, 0x00, 0x00, // ABBA: length 2, 0x0000
			0x21, // RAND IEI (TV)
		];
		expected.extend_from_slice(&rand);
		expected.extend_from_slice(&[0x20, 0x10]); // AUTN IEI, length 16
		expected.extend_from_slice(&autn);
		assert_eq!(bytes, expected);
	}

	#[test]
	fn encodes_security_mode_command() {
		let ue_capability = UeSecurityCapability::from(vec![0xE0, 0x60]);
		let bytes = encode_security_mode_command(0, 2, 1, ue_capability, true).unwrap();
		assert_eq!(
			bytes,
			vec![
				0x7E, 0x00, 0x5D, // EPD, plain, Security Mode Command
				0x02, // NEA0 | NIA2
				0x01, // spare half octet | ngKSI (native, 1)
				0x02, 0xE0, 0x60, // replayed UE security capabilities (LV)
				0xE1, // IMEISV request: IEI 0xE, "requested"
			]
		);
	}

	#[test]
	fn encodes_authentication_reject() {
		// EPD, plain header, message type 0x58 (Authentication Reject).
		assert_eq!(encode_authentication_reject().unwrap(), vec![0x7E, 0x00, 0x58]);
	}

	#[test]
	fn encodes_registration_reject() {
		let bytes = encode_registration_reject(FiveGmmCause::protocol_error_unspecified()).unwrap();
		// EPD, plain header, message type 0x44 (Registration Reject), cause #111.
		assert_eq!(bytes, vec![0x7E, 0x00, 0x44, 0x6F]);
	}
}
