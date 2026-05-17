//! Identity encodings needed toward the SBI (AUSF/UDM).

use std::fmt::Write;

/// SUCI type of identity (TS 24.501 Table 9.11.3.4.1).
const IDENTITY_TYPE_SUCI: u8 = 0b001;
/// SUPI format IMSI (TS 24.501 Table 9.11.3.4.1).
const SUPI_FORMAT_IMSI: u8 = 0b000;
/// Null protection scheme: the scheme output is the plain MSIN (TS 33.501 Annex C).
const NULL_SCHEME: u8 = 0;
/// SUCI value bytes before the scheme output (octets 4..=11 of Figure 9.11.3.4.3).
const SUCI_HEADER_LEN: usize = 8;

/// Appends the BCD digits of `byte` (low nibble first), skipping the `0xF`
/// filler.
fn push_bcd(
	out: &mut String,
	byte: u8,
) {
	for nibble in [byte & 0x0F, byte >> 4] {
		if nibble != 0x0F {
			out.push(char::from_digit(u32::from(nibble), 16).unwrap_or('?'));
		}
	}
}

/// Converts the value of a SUCI 5GS mobile identity (starting at the
/// octet with the type of identity, TS 24.501 Figure 9.11.3.4.3) to the SBI
/// string form `suci-0-<mcc>-<mnc>-<routing ind>-<scheme>-<hn key id>-<output>`
/// (TS 29.503 §6.1.6.2.2, TS 23.003 §2.2B).
///
/// Returns `None` for malformed input or a SUPI format other than IMSI.
pub fn suci_to_sbi_string(value: &[u8]) -> Option<String> {
	if value.len() <= SUCI_HEADER_LEN {
		return None;
	}
	if value[0] & 0b0000_0111 != IDENTITY_TYPE_SUCI {
		return None;
	}
	// TODO: network specific identifier SUPIs (format 0b001) use a NAI.
	if (value[0] >> 4) & 0b0111 != SUPI_FORMAT_IMSI {
		return None;
	}

	// Octet 5: MCC digit 2 | MCC digit 1; octet 6: MNC digit 3 | MCC digit 3;
	// octet 7: MNC digit 2 | MNC digit 1.
	let mut mcc = String::with_capacity(3);
	push_bcd(&mut mcc, value[1]);
	mcc.push(char::from_digit(u32::from(value[2] & 0x0F), 10)?);
	let mut mnc = String::with_capacity(3);
	push_bcd(&mut mnc, value[3]);
	let mnc_digit_3 = value[2] >> 4;
	if mnc_digit_3 != 0x0F {
		mnc.push(char::from_digit(u32::from(mnc_digit_3), 10)?);
	}

	// Octets 8-9: routing indicator digits, 0xF filler.
	let mut routing_indicator = String::with_capacity(4);
	push_bcd(&mut routing_indicator, value[4]);
	push_bcd(&mut routing_indicator, value[5]);
	if routing_indicator.is_empty() {
		routing_indicator.push('0');
	}

	let protection_scheme = value[6] & 0x0F;
	let home_network_key_id = value[7];

	let scheme_output = &value[SUCI_HEADER_LEN..];
	let mut output = String::with_capacity(scheme_output.len() * 2);
	if protection_scheme == NULL_SCHEME {
		// Null scheme output is the MSIN in BCD.
		scheme_output.iter().for_each(|b| push_bcd(&mut output, *b));
	} else {
		scheme_output.iter().for_each(|b| {
			let _ = write!(output, "{b:02x}");
		});
	}

	Some(format!(
		"suci-0-{mcc}-{mnc}-{routing_indicator}-{protection_scheme}-{home_network_key_id}-{output}"
	))
}

/// Serving network name for 5G AKA key derivation (TS 24.501 §9.12.1,
/// TS 33.501 §6.1.1.4): `5G:mnc<MNC>.mcc<MCC>.3gppnetwork.org`, MNC padded
/// to three digits.
pub fn serving_network_name(
	mcc: &str,
	mnc: &str,
) -> String {
	format!("5G:mnc{mnc:0>3}.mcc{mcc}.3gppnetwork.org")
}

#[cfg(test)]
mod tests {
	use super::*;

	/// Mobile identity value from nas-models' Registration Request test
	/// vector: SUCI, IMSI, MCC 208, MNC 93, routing indicator 0, null scheme.
	const SUCI_NULL_SCHEME: [u8; 12] = [
		0x01, 0x02, 0xF8, 0x39, 0xF0, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x47, 0x78,
	];

	#[test]
	fn null_scheme_suci() {
		assert_eq!(
			suci_to_sbi_string(&SUCI_NULL_SCHEME).as_deref(),
			Some("suci-0-208-93-0-0-0-00007487")
		);
	}

	#[test]
	fn three_digit_mnc_routing_indicator_and_profile_a() {
		// MCC 310, MNC 410, RI 1234, scheme 1 (Profile A), HN key 5.
		let value = [
			0x01, 0x13, 0x00, 0x14, 0x21, 0x43, 0x01, 0x05, 0xAB, 0xCD,
		];
		assert_eq!(
			suci_to_sbi_string(&value).as_deref(),
			Some("suci-0-310-410-1234-1-5-abcd")
		);
	}

	#[test]
	fn rejects_non_suci_and_short_values() {
		let mut not_suci = SUCI_NULL_SCHEME;
		not_suci[0] = 0x02; // 5G-GUTI
		assert_eq!(suci_to_sbi_string(&not_suci), None);
		assert_eq!(suci_to_sbi_string(&SUCI_NULL_SCHEME[..8]), None);
	}

	#[test]
	fn serving_network_name_pads_mnc() {
		assert_eq!(serving_network_name("208", "93"), "5G:mnc093.mcc208.3gppnetwork.org");
		assert_eq!(serving_network_name("310", "410"), "5G:mnc410.mcc310.3gppnetwork.org");
	}
}
