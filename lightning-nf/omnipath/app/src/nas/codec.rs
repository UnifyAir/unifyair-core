//! NAS header checks and encoding helpers (TS 24.501 §9).

use bytes::BytesMut;
use nas_models::{
	TlvEncode,
	TlvError,
	message::{
		Nas5gmmStatus,
		NasAuthenticationReject,
		NasAuthenticationRequest,
		NasRegistrationAccept,
		NasRegistrationReject,
		NasSecurityModeCommand,
	},
	types::{
		Abba,
		AuthenticationParameterAutn,
		AuthenticationParameterRand,
		FiveGmmCause,
		FiveGsMobileIdentity,
		FiveGsRegistrationResult,
		FiveGsTrackingAreaIdentityList,
		ImeisvRequest,
		KeySetIdentifier,
		NasKeySetIdentifierValue,
		Nssai,
		RegistrationResultValue,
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

/// A single S-NSSAI: SST and optional SD (TS 23.003 §28.4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SNssai {
	pub sst: u8,
	pub sd: Option<[u8; 3]>,
}

/// 5G-GUTI as carried in a 5GS mobile identity (TS 24.501 Figure 9.11.3.4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Guti {
	/// PLMN identity, encoded as in TS 24.008 Figure 10.5.13.
	pub plmn: [u8; 3],
	pub amf_region_id: u8,
	/// 10 bits.
	pub amf_set_id: u16,
	/// 6 bits.
	pub amf_pointer: u8,
	pub tmsi: u32,
}

/// Type of identity 5G-GUTI with the spare bits set (§9.11.3.4).
const GUTI_IDENTITY_OCTET: u8 = 0xF2;

impl Guti {
	/// Value of the 5GS mobile identity IE (11 octets).
	pub fn encode(&self) -> Vec<u8> {
		let mut value = Vec::with_capacity(11);
		value.push(GUTI_IDENTITY_OCTET);
		value.extend_from_slice(&self.plmn);
		value.push(self.amf_region_id);
		value.push((self.amf_set_id >> 2) as u8);
		value.push((((self.amf_set_id & 0x03) as u8) << 6) | (self.amf_pointer & 0x3F));
		value.extend_from_slice(&self.tmsi.to_be_bytes());
		value
	}
}

/// Value of a 5GS tracking area identity list with one partial list of
/// type "00": TACs of one PLMN (§9.11.3.9). At most 16 TACs.
pub(crate) fn encode_tai_list(
	plmn: [u8; 3],
	tacs: &[[u8; 3]],
) -> Vec<u8> {
	let tacs = &tacs[..tacs.len().min(16)];
	let mut value = Vec::with_capacity(4 + 3 * tacs.len());
	// Bits 7-6: type of list (00); bits 5-1: number of elements - 1.
	value.push((tacs.len().saturating_sub(1) as u8) & 0x1F);
	value.extend_from_slice(&plmn);
	tacs.iter().for_each(|tac| value.extend_from_slice(tac));
	value
}

/// Value of an NSSAI IE: a sequence of length-prefixed S-NSSAIs (§9.11.3.37).
pub(crate) fn encode_nssai(snssais: &[SNssai]) -> Vec<u8> {
	let mut value = Vec::new();
	for snssai in snssais {
		match snssai.sd {
			Some(sd) => {
				value.extend_from_slice(&[4, snssai.sst]);
				value.extend_from_slice(&sd);
			}
			None => value.extend_from_slice(&[1, snssai.sst]),
		}
	}
	value
}

/// Parses an NSSAI IE value, keeping SST and SD and ignoring mapped HPLMN
/// values (§9.11.2.8). Returns `None` if the value is malformed.
pub(crate) fn decode_nssai(value: &[u8]) -> Option<Vec<SNssai>> {
	let mut snssais = Vec::new();
	let mut rest = value;
	while let Some((&len, tail)) = rest.split_first() {
		let len = usize::from(len);
		if len == 0 || tail.len() < len {
			return None;
		}
		let (contents, next) = tail.split_at(len);
		let sd = match len {
			// SST, or SST + mapped HPLMN SST.
			1 | 2 => None,
			// SST + SD [+ mapped SST [+ mapped SD]].
			4 | 5 | 8 => Some([contents[1], contents[2], contents[3]]),
			_ => return None,
		};
		snssais.push(SNssai {
			sst: contents[0],
			sd,
		});
		rest = next;
	}
	Some(snssais)
}

/// The UE's subscribed S-NSSAIs from the UDM (TS 29.503 `Nssai`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SubscribedNssai {
	/// Default S-NSSAIs, used when the UE requests none it may use.
	pub defaults: Vec<SNssai>,
	/// Every subscribed S-NSSAI, defaults included.
	pub all: Vec<SNssai>,
}

/// Allowed NSSAI (TS 23.501 §5.15.5.2.1): the requested S-NSSAIs that are
/// subscribed and served; if there are none, the default subscribed
/// S-NSSAIs that are served. May be empty (cause #62).
pub(crate) fn select_allowed_nssai(
	served: &[SNssai],
	subscribed: &SubscribedNssai,
	requested: &[SNssai],
) -> Vec<SNssai> {
	let permitted = |snssai: &&SNssai| served.contains(snssai) && subscribed.all.contains(snssai);
	let allowed: Vec<SNssai> = requested.iter().filter(permitted).copied().collect();
	if !allowed.is_empty() {
		return allowed;
	}
	subscribed
		.defaults
		.iter()
		.filter(|snssai| served.contains(snssai))
		.copied()
		.collect()
}

/// Parses an SBI SD (6 hex digits, TS 29.571 §5.4.4.2).
pub(crate) fn sd_from_hex(sd: &str) -> Option<[u8; 3]> {
	if sd.len() != 6 {
		return None;
	}
	let mut out = [0u8; 3];
	for (i, byte) in out.iter_mut().enumerate() {
		*byte = u8::from_str_radix(sd.get(i * 2..i * 2 + 2)?, 16).ok()?;
	}
	Some(out)
}

/// Encodes a plain Registration Accept for 3GPP access (§8.2.7); the caller
/// protects it.
pub(crate) fn encode_registration_accept(
	guti: &Guti,
	tai_list: Vec<u8>,
	allowed_nssai: &[SNssai],
) -> Result<Vec<u8>, TlvError> {
	let mut accept = NasRegistrationAccept::new(
		plain_header(),
		FiveGsRegistrationResult::new(RegistrationResultValue::ThreeGppAccess),
	)
	.with_nas_5g_guti(FiveGsMobileIdentity(guti.encode()))
	.with_nas_tai_list(FiveGsTrackingAreaIdentityList::from(tai_list));
	if !allowed_nssai.is_empty() {
		accept = accept.with_nas_allowed_nssai(Nssai::from(encode_nssai(allowed_nssai)));
	}
	encode_nas(&accept)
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
	fn encodes_registration_accept() {
		// Values from nas-models' Registration Accept test vector.
		let guti = Guti {
			plmn: [0x02, 0xF8, 0x39], // MCC 208, MNC 93
			amf_region_id: 0xCA,
			amf_set_id: 0x3F8,
			amf_pointer: 0,
			tmsi: 1,
		};
		let tai_list = encode_tai_list([0x02, 0xF8, 0x39], &[[0x00, 0x00, 0x01]]);
		let nssai = [
			SNssai {
				sst: 1,
				sd: Some([0x01, 0x02, 0x03]),
			},
			SNssai {
				sst: 1,
				sd: Some([0x11, 0x22, 0x33]),
			},
		];
		let bytes = encode_registration_accept(&guti, tai_list, &nssai).unwrap();
		assert_eq!(
			bytes,
			vec![
				0x7E, 0x00, 0x42, // EPD, plain, Registration Accept
				0x01, 0x01, // 5GS registration result: 3GPP access
				0x77, 0x00, 0x0B, 0xF2, 0x02, 0xF8, 0x39, 0xCA, 0xFE, 0x00, 0x00, 0x00, 0x00,
				0x01, // 5G-GUTI
				0x54, 0x07, 0x00, 0x02, 0xF8, 0x39, 0x00, 0x00, 0x01, // TAI list
				0x15, 0x0A, 0x04, 0x01, 0x01, 0x02, 0x03, 0x04, 0x01, 0x11, 0x22,
				0x33, // allowed NSSAI
			]
		);
	}

	#[test]
	fn guti_packs_set_id_and_pointer() {
		let guti = Guti {
			plmn: [0x13, 0x00, 0x14],
			amf_region_id: 0x01,
			amf_set_id: 0x3FF,
			amf_pointer: 0x3F,
			tmsi: 0xDEADBEEF,
		};
		assert_eq!(
			guti.encode(),
			vec![0xF2, 0x13, 0x00, 0x14, 0x01, 0xFF, 0xFF, 0xDE, 0xAD, 0xBE, 0xEF]
		);
	}

	#[test]
	fn decodes_nssai_with_mapped_values() {
		let value = [
			0x01, 0x01, // SST 1
			0x04, 0x02, 0xAA, 0xBB, 0xCC, // SST 2, SD
			0x05, 0x03, 0x00, 0x00, 0x01, 0x09, // SST 3, SD, mapped SST
			0x02, 0x04, 0x07, // SST 4, mapped SST
		];
		assert_eq!(
			decode_nssai(&value),
			Some(vec![
				SNssai { sst: 1, sd: None },
				SNssai { sst: 2, sd: Some([0xAA, 0xBB, 0xCC]) },
				SNssai { sst: 3, sd: Some([0x00, 0x00, 0x01]) },
				SNssai { sst: 4, sd: None },
			])
		);
		assert_eq!(decode_nssai(&[0x04, 0x01]), None, "truncated");
		assert_eq!(decode_nssai(&[0x03, 0x01, 0x02, 0x03]), None, "invalid length");
	}

	#[test]
	fn allowed_nssai_is_requested_permitted_or_served_defaults() {
		let a = SNssai { sst: 1, sd: Some([0, 0, 1]) };
		let b = SNssai { sst: 1, sd: None };
		let c = SNssai { sst: 2, sd: None };
		let d = SNssai { sst: 3, sd: None };
		let subscribed = SubscribedNssai {
			defaults: vec![a, d],
			all: vec![a, b, c, d],
		};
		let served = [a, b, d];
		// Requested, subscribed and served.
		assert_eq!(select_allowed_nssai(&served, &subscribed, &[b, c]), vec![b]);
		// None usable -> served defaults.
		assert_eq!(select_allowed_nssai(&served, &subscribed, &[c]), vec![a, d]);
		assert_eq!(select_allowed_nssai(&served, &subscribed, &[]), vec![a, d]);
		// Served but not subscribed is never allowed.
		let only_a = SubscribedNssai { defaults: vec![a], all: vec![a] };
		assert_eq!(select_allowed_nssai(&served, &only_a, &[b]), vec![a]);
		// Nothing served -> empty.
		assert!(select_allowed_nssai(&[c], &only_a, &[]).is_empty());
	}

	#[test]
	fn parses_sbi_sd() {
		assert_eq!(sd_from_hex("010203"), Some([1, 2, 3]));
		assert_eq!(sd_from_hex("FfFfFf"), Some([0xFF; 3]));
		assert_eq!(sd_from_hex("01020"), None);
		assert_eq!(sd_from_hex("0102zz"), None);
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
