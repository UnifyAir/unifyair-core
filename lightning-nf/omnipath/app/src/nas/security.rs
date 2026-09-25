//! 5G NAS security context of a UE (TS 33.501 §6.7, TS 24.501 §4.4).

use nas_security::{
	CipheringAlgorithm,
	Direction,
	IntegrityAlgorithm,
	NasCount,
	SecurityError,
	apply_cipher,
	compute_mac,
	derive_kamf,
	derive_kgnb,
	derive_knas_enc,
	derive_knas_int,
};
use thiserror::Error;

use super::codec::EPD_5GMM;
use crate::config::NasSecurity;

/// Security header types (TS 24.501 §9.3.1).
pub(crate) const SHT_PLAIN: u8 = 0x0;
pub(crate) const SHT_INTEGRITY: u8 = 0x1;
pub(crate) const SHT_INTEGRITY_CIPHERED: u8 = 0x2;
pub(crate) const SHT_INTEGRITY_NEW_CONTEXT: u8 = 0x3;
pub(crate) const SHT_INTEGRITY_CIPHERED_NEW_CONTEXT: u8 = 0x4;

/// EPD, security header type, MAC (4), SQN (§9.1.1).
pub(crate) const PROTECTED_HEADER_LEN: usize = 7;

fn is_ciphered(security_header_type: u8) -> bool {
	matches!(
		security_header_type,
		SHT_INTEGRITY_CIPHERED | SHT_INTEGRITY_CIPHERED_NEW_CONTEXT
	)
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum UnprotectError {
	#[error("Protected NAS PDU too short: {0} bytes")]
	TooShort(usize),

	#[error("Unknown security header type {0}")]
	UnknownHeaderType(u8),

	#[error("NAS MAC verification failed")]
	MacFailure,

	#[error(transparent)]
	Algorithm(#[from] SecurityError),
}

/// Keys, algorithms and NAS COUNTs shared with the UE.
pub struct NasSecurityContext {
	pub ngksi: u8,
	pub integrity: IntegrityAlgorithm,
	pub ciphering: CipheringAlgorithm,
	kamf: [u8; 32],
	knas_int: [u8; 16],
	knas_enc: [u8; 16],
	pub dl_count: NasCount,
	/// COUNT expected for the next uplink message.
	pub ul_count: NasCount,
	/// COUNT of the last verified uplink message.
	pub last_ul_count: Option<NasCount>,
}

// Manual impl so keys never reach logs.
impl std::fmt::Debug for NasSecurityContext {
	fn fmt(
		&self,
		f: &mut std::fmt::Formatter<'_>,
	) -> std::fmt::Result {
		f.debug_struct("NasSecurityContext")
			.field("ngksi", &self.ngksi)
			.field("integrity", &self.integrity)
			.field("ciphering", &self.ciphering)
			.field("dl_count", &self.dl_count)
			.field("ul_count", &self.ul_count)
			.field("last_ul_count", &self.last_ul_count)
			.finish_non_exhaustive()
	}
}

impl NasSecurityContext {
	/// Derives a new native context from K_SEAF after 5G AKA
	/// (TS 33.501 Annex A.7, A.8). `supi` is the SUPI value without its
	/// type prefix; COUNTs start at zero.
	pub fn new(
		kseaf: &[u8; 32],
		supi: &str,
		abba: &[u8],
		ngksi: u8,
		integrity: IntegrityAlgorithm,
		ciphering: CipheringAlgorithm,
	) -> Self {
		let kamf = derive_kamf(kseaf, supi, abba);
		Self {
			ngksi,
			integrity,
			ciphering,
			knas_int: derive_knas_int(&kamf, integrity),
			knas_enc: derive_knas_enc(&kamf, ciphering),
			kamf,
			dl_count: NasCount::default(),
			ul_count: NasCount::default(),
			last_ul_count: None,
		}
	}

	/// K_AMF, the input for K_gNB derivation (TS 33.501 Annex A.9).
	pub fn kamf(&self) -> &[u8; 32] {
		&self.kamf
	}

	/// K_gNB for 3GPP access from the COUNT of the latest uplink NAS message
	/// (TS 33.501 Annex A.9): during registration this is the Security Mode
	/// Complete, which is also the COUNT the UE derives K_gNB with.
	pub fn kgnb(&self) -> [u8; 32] {
		let count = self.last_ul_count.map_or(0, NasCount::value);
		derive_kgnb(&self.kamf, count)
	}

	/// Protects a plain downlink 5GMM message with `security_header_type`
	/// (§4.4.3, §9.1.1) and advances the downlink COUNT.
	pub fn protect(
		&mut self,
		plain: &[u8],
		security_header_type: u8,
	) -> Result<Vec<u8>, SecurityError> {
		let count = self.dl_count;
		let mut payload = plain.to_vec();
		if is_ciphered(security_header_type) {
			apply_cipher(
				self.ciphering,
				&self.knas_enc,
				count.value(),
				Direction::Downlink,
				&mut payload,
			)?;
		}
		// The MAC covers the sequence number and the (ciphered) message.
		let mut covered = Vec::with_capacity(payload.len() + 1);
		covered.push(count.sqn());
		covered.extend_from_slice(&payload);
		let mac = compute_mac(
			self.integrity,
			&self.knas_int,
			count.value(),
			Direction::Downlink,
			&covered,
		)?;

		let mut pdu = Vec::with_capacity(PROTECTED_HEADER_LEN + payload.len());
		pdu.push(EPD_5GMM);
		pdu.push(security_header_type);
		pdu.extend_from_slice(&mac);
		pdu.extend_from_slice(&covered);
		self.dl_count.increment();
		Ok(pdu)
	}

	/// Verifies and, if needed, deciphers a protected uplink 5GMM message,
	/// returning the plain message and advancing the uplink COUNT.
	pub fn unprotect(
		&mut self,
		pdu: &[u8],
	) -> Result<Vec<u8>, UnprotectError> {
		if pdu.len() <= PROTECTED_HEADER_LEN {
			return Err(UnprotectError::TooShort(pdu.len()));
		}
		let security_header_type = pdu[1] & 0x0F;
		if !(SHT_INTEGRITY..=SHT_INTEGRITY_CIPHERED_NEW_CONTEXT).contains(&security_header_type) {
			return Err(UnprotectError::UnknownHeaderType(security_header_type));
		}
		let received_mac = &pdu[2..6];
		let sqn = pdu[6];
		let count = self.ul_count.estimate(sqn);

		let expected_mac = compute_mac(
			self.integrity,
			&self.knas_int,
			count.value(),
			Direction::Uplink,
			&pdu[6..],
		)?;
		if expected_mac != received_mac {
			return Err(UnprotectError::MacFailure);
		}

		let mut payload = pdu[PROTECTED_HEADER_LEN..].to_vec();
		if is_ciphered(security_header_type) {
			apply_cipher(
				self.ciphering,
				&self.knas_enc,
				count.value(),
				Direction::Uplink,
				&mut payload,
			)?;
		}
		self.ul_count.accept(count);
		self.last_ul_count = Some(count);
		Ok(payload)
	}
}

/// Bit for algorithm `id` in the 5G-EA/5G-IA octets of the UE security
/// capability (TS 24.501 §9.11.3.54): EA0/IA0 is the most significant bit.
fn supports(
	capability_octet: u8,
	id: u8,
) -> bool {
	capability_octet & (0x80 >> id) != 0
}

/// Picks the first algorithm in the AMF's priority order that the UE and
/// this AMF support (TS 33.501 §6.7.2). `ue_ea`/`ue_ia` are octets 1 and 2
/// of the UE security capability value.
///
/// Returns `None` when no integrity algorithm fits. NIA0 is never selected:
/// null integrity is only for unauthenticated emergency sessions (§5.5.2).
pub fn select_algorithms(
	config: &NasSecurity,
	ue_ea: u8,
	ue_ia: u8,
) -> Option<(IntegrityAlgorithm, CipheringAlgorithm)> {
	let integrity = config
		.integrity_order
		.iter()
		.filter_map(|name| IntegrityAlgorithm::from_name(name))
		.find(|alg| {
			*alg != IntegrityAlgorithm::Nia0 && alg.is_implemented() && supports(ue_ia, *alg as u8)
		})?;
	let ciphering = config
		.ciphering_order
		.iter()
		.filter_map(|name| CipheringAlgorithm::from_name(name))
		.find(|alg| alg.is_implemented() && supports(ue_ea, *alg as u8))
		// Every UE supports NEA0 (TS 33.501 §5.11.1.1).
		.unwrap_or(CipheringAlgorithm::Nea0);
	Some((integrity, ciphering))
}

/// Converts a 5G-EA or 5G-IA octet of the NAS UE security capability
/// (bit 8 = algorithm 0, TS 24.501 §9.11.3.54) to the 16-bit NGAP
/// algorithm bitmap, whose first bit is algorithm 1 (TS 38.413 §9.3.1.86).
pub fn ngap_algorithm_bits(capability_octet: u8) -> [u8; 2] {
	[capability_octet << 1, 0]
}

/// The SUPI value without its type prefix (`imsi-001010000000001` ->
/// `001010000000001`), as used for K_AMF derivation.
pub fn supi_value(supi: &str) -> &str {
	supi.split_once('-').map_or(supi, |(_, value)| value)
}

#[cfg(test)]
mod tests {
	use nas_security::nia2;

	use super::*;

	fn config(
		integrity: &[&str],
		ciphering: &[&str],
	) -> NasSecurity {
		NasSecurity {
			integrity_order: integrity.iter().map(|s| s.to_string()).collect(),
			ciphering_order: ciphering.iter().map(|s| s.to_string()).collect(),
		}
	}

	#[test]
	fn selects_first_mutually_supported_algorithms() {
		// UE: EA0, EA1, EA2 / IA1, IA2 (0xE0, 0x60).
		let cfg = config(&["NIA2", "NIA1"], &["NEA2", "NEA0"]);
		assert_eq!(
			select_algorithms(&cfg, 0xE0, 0x60),
			Some((IntegrityAlgorithm::Nia2, CipheringAlgorithm::Nea2))
		);
	}

	#[test]
	fn never_selects_nia0_and_falls_back_to_nea0() {
		let cfg = config(&["NIA0", "NIA2"], &["NEA2"]);
		// UE: EA0 only / IA0 and IA2.
		assert_eq!(
			select_algorithms(&cfg, 0x80, 0xA0),
			Some((IntegrityAlgorithm::Nia2, CipheringAlgorithm::Nea0))
		);
		// UE without NIA2 (only IA0/IA1): no usable integrity algorithm.
		assert_eq!(select_algorithms(&cfg, 0x80, 0xC0), None);
	}

	#[test]
	fn ngap_algorithm_bits_drop_null_algorithm() {
		// EA0, EA1, EA2 -> NEA1, NEA2.
		assert_eq!(ngap_algorithm_bits(0xE0), [0xC0, 0x00]);
		// EA0..EA3 -> NEA1..NEA3.
		assert_eq!(ngap_algorithm_bits(0xF0), [0xE0, 0x00]);
	}

	#[test]
	fn supi_prefix_is_stripped() {
		assert_eq!(supi_value("imsi-208930000000003"), "208930000000003");
		assert_eq!(supi_value("208930000000003"), "208930000000003");
	}

	fn context(ciphering: CipheringAlgorithm) -> NasSecurityContext {
		NasSecurityContext::new(
			&[0x11; 32],
			"208930000000003",
			&[0, 0],
			0,
			IntegrityAlgorithm::Nia2,
			ciphering,
		)
	}

	#[test]
	fn protect_layout_and_mac() {
		let mut ctx = context(CipheringAlgorithm::Nea0);
		let plain = [0x7E, 0x00, 0x5D, 0x02];
		let pdu = ctx.protect(&plain, SHT_INTEGRITY_NEW_CONTEXT).unwrap();
		assert_eq!(&pdu[..2], &[0x7E, 0x03]);
		assert_eq!(pdu[6], 0, "first downlink SQN");
		assert_eq!(&pdu[7..], &plain);
		let mut covered = vec![0u8];
		covered.extend_from_slice(&plain);
		let mac = nia2(&ctx.knas_int, 0, 1, Direction::Downlink, &covered);
		assert_eq!(&pdu[2..6], &mac);
		assert_eq!(ctx.dl_count.value(), 1);
	}

	/// Builds an uplink PDU the way a UE would.
	fn uplink(
		ctx: &NasSecurityContext,
		count: u32,
		sht: u8,
		plain: &[u8],
	) -> Vec<u8> {
		let mut payload = plain.to_vec();
		if is_ciphered(sht) {
			apply_cipher(ctx.ciphering, &ctx.knas_enc, count, Direction::Uplink, &mut payload)
				.unwrap();
		}
		let mut covered = vec![(count & 0xFF) as u8];
		covered.extend_from_slice(&payload);
		let mac = compute_mac(ctx.integrity, &ctx.knas_int, count, Direction::Uplink, &covered)
			.unwrap();
		let mut pdu = vec![EPD_5GMM, sht];
		pdu.extend_from_slice(&mac);
		pdu.extend_from_slice(&covered);
		pdu
	}

	#[test]
	fn unprotects_ciphered_uplink_and_rejects_replay() {
		let mut ctx = context(CipheringAlgorithm::Nea2);
		let plain = [0x7E, 0x00, 0x5E, 0x77, 0x00, 0x09];
		let pdu = uplink(&ctx, 0, SHT_INTEGRITY_CIPHERED_NEW_CONTEXT, &plain);
		assert_ne!(&pdu[7..], &plain, "payload is ciphered");
		assert_eq!(ctx.unprotect(&pdu).unwrap(), plain);
		assert_eq!(ctx.ul_count.value(), 1);
		// Replaying COUNT 0 is read as COUNT 0x100 and fails the MAC.
		assert_eq!(ctx.unprotect(&pdu), Err(UnprotectError::MacFailure));
	}

	#[test]
	fn rejects_tampered_uplink() {
		let mut ctx = context(CipheringAlgorithm::Nea0);
		let mut pdu = uplink(&ctx, 0, SHT_INTEGRITY, &[0x7E, 0x00, 0x5E]);
		*pdu.last_mut().unwrap() ^= 0x01;
		assert_eq!(ctx.unprotect(&pdu), Err(UnprotectError::MacFailure));
		assert_eq!(ctx.ul_count.value(), 0);
	}
}
