//! 5G NAS security primitives.
//!
//! - Key derivation: K_AMF and NAS keys (TS 33.501 Annex A.7, A.8) using the
//!   generic KDF of TS 33.220 Annex B.2.
//! - 128-NIA2 (AES-CMAC) integrity and 128-NEA2 (AES-CTR) ciphering, which
//!   are 128-EIA2/128-EEA2 of TS 33.401 Annex B (TS 33.501 Annex D).
//! - NAS COUNT handling.

use aes::Aes128;
use cmac::{Cmac, Mac as _};
use ctr::cipher::{KeyIvInit, StreamCipher};
use hmac::Hmac;
use sha2::Sha256;
use thiserror::Error;

/// FC for K_AMF derivation (TS 33.501 Annex A.7.0).
const FC_KAMF: u8 = 0x6D;
/// FC for NAS key derivation (TS 33.501 Annex A.8).
const FC_ALGORITHM_KEY: u8 = 0x69;
/// FC for K_gNB / K_N3IWF derivation (TS 33.501 Annex A.9).
const FC_KGNB: u8 = 0x6E;
/// Access type distinguisher for 3GPP access (TS 33.501 Table A.9-1).
const ACCESS_TYPE_3GPP: u8 = 0x01;
/// Algorithm type distinguishers (TS 33.501 Table A.8-1).
const N_NAS_ENC_ALG: u8 = 0x01;
const N_NAS_INT_ALG: u8 = 0x02;

/// BEARER input for NAS over 3GPP access (TS 33.501 §6.4.3.1).
pub const BEARER_3GPP: u8 = 0x01;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
	Uplink = 0,
	Downlink = 1,
}

/// 5G NAS integrity algorithms (TS 33.501 §5.11.1.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntegrityAlgorithm {
	Nia0 = 0,
	Nia1 = 1,
	Nia2 = 2,
	Nia3 = 3,
}

/// 5G NAS ciphering algorithms (TS 33.501 §5.11.1.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CipheringAlgorithm {
	Nea0 = 0,
	Nea1 = 1,
	Nea2 = 2,
	Nea3 = 3,
}

impl IntegrityAlgorithm {
	/// Algorithms this crate can run.
	pub fn is_implemented(self) -> bool {
		matches!(self, Self::Nia0 | Self::Nia2)
	}

	pub fn from_name(name: &str) -> Option<Self> {
		match name.to_ascii_uppercase().as_str() {
			"NIA0" => Some(Self::Nia0),
			"NIA1" => Some(Self::Nia1),
			"NIA2" => Some(Self::Nia2),
			"NIA3" => Some(Self::Nia3),
			_ => None,
		}
	}
}

impl CipheringAlgorithm {
	/// Algorithms this crate can run.
	pub fn is_implemented(self) -> bool {
		matches!(self, Self::Nea0 | Self::Nea2)
	}

	pub fn from_name(name: &str) -> Option<Self> {
		match name.to_ascii_uppercase().as_str() {
			"NEA0" => Some(Self::Nea0),
			"NEA1" => Some(Self::Nea1),
			"NEA2" => Some(Self::Nea2),
			"NEA3" => Some(Self::Nea3),
			_ => None,
		}
	}
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SecurityError {
	#[error("Algorithm {0} is not implemented")]
	NotImplemented(&'static str),
}

/// Generic 3GPP KDF (TS 33.220 Annex B.2): HMAC-SHA-256(key, S) with
/// S = FC || P0 || L0 || P1 || L1 || ..., each L a 2-byte big-endian length.
pub fn kdf(
	key: &[u8],
	fc: u8,
	params: &[&[u8]],
) -> [u8; 32] {
	let mut mac = <Hmac<Sha256> as hmac::Mac>::new_from_slice(key)
		.expect("HMAC accepts keys of any length");
	hmac::Mac::update(&mut mac, &[fc]);
	for param in params {
		hmac::Mac::update(&mut mac, param);
		let len = u16::try_from(param.len()).expect("KDF parameter longer than 65535 bytes");
		hmac::Mac::update(&mut mac, &len.to_be_bytes());
	}
	hmac::Mac::finalize(mac).into_bytes().into()
}

/// K_AMF = KDF(K_SEAF, 0x6D, SUPI, ABBA) (TS 33.501 Annex A.7.0).
///
/// `supi` is the SUPI value without its type prefix, e.g. the IMSI digits
/// for an `imsi-...` SUPI.
pub fn derive_kamf(
	kseaf: &[u8; 32],
	supi: &str,
	abba: &[u8],
) -> [u8; 32] {
	kdf(kseaf, FC_KAMF, &[supi.as_bytes(), abba])
}

/// K_NASint: the 128 least significant bits of
/// KDF(K_AMF, 0x69, 0x02, algorithm id) (TS 33.501 Annex A.8).
pub fn derive_knas_int(
	kamf: &[u8; 32],
	algorithm: IntegrityAlgorithm,
) -> [u8; 16] {
	low_128(kdf(kamf, FC_ALGORITHM_KEY, &[&[N_NAS_INT_ALG], &[algorithm as u8]]))
}

/// K_NASenc: the 128 least significant bits of
/// KDF(K_AMF, 0x69, 0x01, algorithm id) (TS 33.501 Annex A.8).
pub fn derive_knas_enc(
	kamf: &[u8; 32],
	algorithm: CipheringAlgorithm,
) -> [u8; 16] {
	low_128(kdf(kamf, FC_ALGORITHM_KEY, &[&[N_NAS_ENC_ALG], &[algorithm as u8]]))
}

/// K_gNB = KDF(K_AMF, 0x6E, uplink NAS COUNT, access type distinguisher)
/// for 3GPP access (TS 33.501 Annex A.9).
pub fn derive_kgnb(
	kamf: &[u8; 32],
	uplink_nas_count: u32,
) -> [u8; 32] {
	kdf(kamf, FC_KGNB, &[&uplink_nas_count.to_be_bytes(), &[ACCESS_TYPE_3GPP]])
}

fn low_128(key: [u8; 32]) -> [u8; 16] {
	let mut out = [0u8; 16];
	out.copy_from_slice(&key[16..]);
	out
}

/// COUNT || BEARER || DIRECTION || 0^26, the 64-bit prefix shared by
/// 128-EIA2 and 128-EEA2 (TS 33.401 B.1.3, B.2.3).
fn count_bearer_direction(
	count: u32,
	bearer: u8,
	direction: Direction,
) -> [u8; 8] {
	let mut block = [0u8; 8];
	block[..4].copy_from_slice(&count.to_be_bytes());
	block[4] = ((bearer & 0x1F) << 3) | ((direction as u8) << 2);
	block
}

/// 128-NIA2 (= 128-EIA2, TS 33.401 B.2.3): the first 32 bits of
/// AES-CMAC(key, COUNT || BEARER || DIRECTION || 0^26 || message).
pub fn nia2(
	key: &[u8; 16],
	count: u32,
	bearer: u8,
	direction: Direction,
	message: &[u8],
) -> [u8; 4] {
	let mut mac = <Cmac<Aes128> as cmac::Mac>::new_from_slice(key).expect("16-byte AES key");
	mac.update(&count_bearer_direction(count, bearer, direction));
	mac.update(message);
	let tag = mac.finalize().into_bytes();
	[tag[0], tag[1], tag[2], tag[3]]
}

/// 128-NEA2 (= 128-EEA2, TS 33.401 B.1.3): AES-128-CTR with initial counter
/// block COUNT || BEARER || DIRECTION || 0^26 || 0^64. Encrypts or decrypts
/// `data` in place.
pub fn nea2(
	key: &[u8; 16],
	count: u32,
	bearer: u8,
	direction: Direction,
	data: &mut [u8],
) {
	let mut iv = [0u8; 16];
	iv[..8].copy_from_slice(&count_bearer_direction(count, bearer, direction));
	let mut cipher = ctr::Ctr128BE::<Aes128>::new(key.into(), &iv.into());
	cipher.apply_keystream(data);
}

/// Computes the 32-bit NAS MAC with `algorithm`.
pub fn compute_mac(
	algorithm: IntegrityAlgorithm,
	key: &[u8; 16],
	count: u32,
	direction: Direction,
	message: &[u8],
) -> Result<[u8; 4], SecurityError> {
	match algorithm {
		// NIA0 produces an all-zero MAC (TS 33.501 §D.1).
		IntegrityAlgorithm::Nia0 => Ok([0; 4]),
		IntegrityAlgorithm::Nia2 => Ok(nia2(key, count, BEARER_3GPP, direction, message)),
		IntegrityAlgorithm::Nia1 => Err(SecurityError::NotImplemented("128-NIA1")),
		IntegrityAlgorithm::Nia3 => Err(SecurityError::NotImplemented("128-NIA3")),
	}
}

/// Ciphers or deciphers `data` in place with `algorithm`.
pub fn apply_cipher(
	algorithm: CipheringAlgorithm,
	key: &[u8; 16],
	count: u32,
	direction: Direction,
	data: &mut [u8],
) -> Result<(), SecurityError> {
	match algorithm {
		CipheringAlgorithm::Nea0 => Ok(()),
		CipheringAlgorithm::Nea2 => {
			nea2(key, count, BEARER_3GPP, direction, data);
			Ok(())
		}
		CipheringAlgorithm::Nea1 => Err(SecurityError::NotImplemented("128-NEA1")),
		CipheringAlgorithm::Nea3 => Err(SecurityError::NotImplemented("128-NEA3")),
	}
}

/// NAS COUNT: 16-bit overflow counter || 8-bit sequence number
/// (TS 24.501 §4.4.3.1).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NasCount(u32);

impl NasCount {
	pub fn value(self) -> u32 {
		self.0
	}

	pub fn sqn(self) -> u8 {
		(self.0 & 0xFF) as u8
	}

	/// Advances to the next COUNT after a message was sent or accepted.
	pub fn increment(&mut self) {
		self.0 = (self.0 + 1) & 0x00FF_FFFF;
	}

	/// Estimates the full uplink COUNT from a received SQN, assuming the
	/// overflow counter advanced if the SQN wrapped (TS 24.501 §4.4.3.1).
	pub fn estimate(
		self,
		sqn: u8,
	) -> NasCount {
		let overflow = self.0 >> 8;
		let overflow = if sqn < self.sqn() { overflow + 1 } else { overflow };
		NasCount(((overflow << 8) | u32::from(sqn)) & 0x00FF_FFFF)
	}

	/// Sets the COUNT to `accepted` + 1 after a verified uplink message.
	pub fn accept(
		&mut self,
		accepted: NasCount,
	) {
		self.0 = accepted.0;
		self.increment();
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	fn hex<const N: usize>(s: &str) -> [u8; N] {
		let s: String = s.split_whitespace().collect();
		let mut out = [0u8; N];
		for (i, byte) in out.iter_mut().enumerate() {
			*byte = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap();
		}
		out
	}

	/// TS 33.401 Annex C.2.2, 128-EIA2 Test Set 2.
	#[test]
	fn nia2_test_set_2() {
		let key: [u8; 16] = hex("d3c5d592 327fb11c 4035c668 0af8c6d1");
		let message: [u8; 8] = hex("484583d5 afe082ae");
		let mac = nia2(&key, 0x398a59b4, 0x1a, Direction::Downlink, &message);
		assert_eq!(mac, hex::<4>("b93787e6"));
	}

	/// TS 33.401 Annex C.1.1, 128-EEA2 Test Set 1 (253 bits: the last 3
	/// bits of the final byte are not part of the data).
	#[test]
	fn nea2_test_set_1() {
		let key: [u8; 16] = hex("d3c5d592 327fb11c 4035c668 0af8c6d1");
		let mut data: [u8; 32] = hex(
			"981ba682 4c1bfb1a b4854720 29b71d80 8ce33e2c c3c0b5fc 1f3de8a6 dc66b1f0",
		);
		let expected: [u8; 32] = hex(
			"e9fed8a6 3d155304 d71df20b f3e82214 b20ed7da d2f233dc 3c22d7bd eeed8e78",
		);
		nea2(&key, 0x398a59b4, 0x15, Direction::Downlink, &mut data);
		assert_eq!(data[..31], expected[..31]);
		assert_eq!(data[31] & 0xF8, expected[31] & 0xF8);
	}

	#[test]
	fn nea2_round_trips() {
		let key = [7u8; 16];
		let plain = b"security mode complete".to_vec();
		let mut data = plain.clone();
		nea2(&key, 5, BEARER_3GPP, Direction::Uplink, &mut data);
		assert_ne!(data, plain);
		nea2(&key, 5, BEARER_3GPP, Direction::Uplink, &mut data);
		assert_eq!(data, plain);
	}

	#[test]
	fn kdf_input_string_layout() {
		// S = FC || P0 || L0 || P1 || L1 (TS 33.220 B.2.0).
		let key = [0x0B; 32];
		let mut s = vec![FC_KAMF];
		s.extend_from_slice(b"208930000000003");
		s.extend_from_slice(&[0x00, 0x0F]);
		s.extend_from_slice(&[0x00, 0x00]);
		s.extend_from_slice(&[0x00, 0x02]);
		let mut mac = <Hmac<Sha256> as hmac::Mac>::new_from_slice(&key).unwrap();
		hmac::Mac::update(&mut mac, &s);
		let expected: [u8; 32] = hmac::Mac::finalize(mac).into_bytes().into();
		assert_eq!(derive_kamf(&key, "208930000000003", &[0x00, 0x00]), expected);
	}

	#[test]
	fn kgnb_input_string_layout() {
		// S = 0x6E || COUNT || 0x00 0x04 || 0x01 || 0x00 0x01.
		let kamf = [0x5A; 32];
		let mut mac = <Hmac<Sha256> as hmac::Mac>::new_from_slice(&kamf).unwrap();
		hmac::Mac::update(&mut mac, &[0x6E, 0x00, 0x01, 0x02, 0x03, 0x00, 0x04, 0x01, 0x00, 0x01]);
		let expected: [u8; 32] = hmac::Mac::finalize(mac).into_bytes().into();
		assert_eq!(derive_kgnb(&kamf, 0x0001_0203), expected);
		assert_ne!(derive_kgnb(&kamf, 0), derive_kgnb(&kamf, 1));
	}

	#[test]
	fn nas_keys_are_low_128_bits_and_distinct() {
		let kamf = [0x42; 32];
		let int = derive_knas_int(&kamf, IntegrityAlgorithm::Nia2);
		let enc = derive_knas_enc(&kamf, CipheringAlgorithm::Nea2);
		let full_int = kdf(&kamf, FC_ALGORITHM_KEY, &[&[N_NAS_INT_ALG], &[2]]);
		assert_eq!(int, full_int[16..]);
		assert_ne!(int, enc);
	}

	#[test]
	fn nas_count_estimates_overflow() {
		let mut count = NasCount::default();
		assert_eq!(count.estimate(0), NasCount(0));
		count.accept(NasCount(0x00_00FE));
		assert_eq!(count.value(), 0xFF);
		// SQN 0x00 after expecting 0xFF: overflow counter advanced.
		assert_eq!(count.estimate(0x00).value(), 0x0100);
		assert_eq!(count.estimate(0xFF).value(), 0x00FF);
	}

	#[test]
	fn nia0_mac_is_zero() {
		let mac = compute_mac(IntegrityAlgorithm::Nia0, &[0; 16], 0, Direction::Uplink, b"x");
		assert_eq!(mac, Ok([0; 4]));
	}
}
