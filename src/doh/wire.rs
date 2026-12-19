use crate::config::normalize_hostname;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, ErrorKind};
use std::net::Ipv4Addr;

pub(super) const MAX_MESSAGE: usize = 65535;
pub(super) const MAX_TTL: u32 = 86400;

#[derive(Debug, PartialEq, Eq, Clone)]
pub(super) struct Answer {
    pub ips: Vec<Ipv4Addr>,
    pub ttl: u32,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Negative {
    NxDomain,
    NoData,
    IncompleteAlias,
    Referral,
}
impl std::fmt::Display for Negative {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::NxDomain => "NXDOMAIN",
            Self::NoData => "NODATA",
            Self::IncompleteAlias => "incomplete CNAME chain",
            Self::Referral => "DNS referral",
        })
    }
}
impl std::error::Error for Negative {}
pub(super) fn is_nxdomain(e: &io::Error) -> bool {
    e.get_ref().and_then(|x| x.downcast_ref::<Negative>()) == Some(&Negative::NxDomain)
}

pub(super) fn invalid(msg: &'static str) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, msg)
}

pub(super) fn query(name: &str, id: u16) -> io::Result<Vec<u8>> {
    let name = normalize_hostname(name).map_err(|e| io::Error::new(ErrorKind::InvalidInput, e))?;
    let mut bytes = Vec::with_capacity(name.len() + 18);
    bytes.extend_from_slice(&id.to_be_bytes());
    bytes.extend_from_slice(&[1, 0, 0, 1, 0, 0, 0, 0, 0, 0]); // RD, QDCOUNT=1
    for label in name.split('.') {
        bytes.push(label.len() as u8);
        bytes.extend_from_slice(label.as_bytes());
    }
    bytes.extend_from_slice(&[0, 0, 1, 0, 1]); // root, A, IN
    Ok(bytes)
}

pub fn public_address(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !ip.is_private()
        && !ip.is_loopback()
        && !ip.is_link_local()
        && !ip.is_documentation()
        && a != 0
        && a < 224
        && !(a == 100 && (64..=127).contains(&b))
        && !(a == 198 && matches!(b, 18 | 19))
        && !(a == 192 && b == 0 && c == 0 && !matches!(ip.octets()[3], 9 | 10))
        && !(a == 192 && b == 88 && c == 99)
        && ip != Ipv4Addr::new(195, 175, 254, 2)
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct WireName(Vec<Vec<u8>>);

impl WireName {
    fn from_hostname(host: &str) -> Self {
        if host.is_empty() {
            return Self(Vec::new());
        }
        Self(
            host.split('.')
                .map(|label| label.bytes().map(|b| b.to_ascii_lowercase()).collect())
                .collect(),
        )
    }

    fn is_root(&self) -> bool {
        self.0.is_empty()
    }

    /// RFC 4034 §3.1.3 label count for RRSIG validation: excludes the root label and any leftmost
    /// wildcard `*` label.
    fn rrsig_label_count(&self) -> usize {
        match self.0.first().map(Vec::as_slice) {
            Some(b"*") => self.0.len() - 1,
            _ => self.0.len(),
        }
    }

    /// True iff `self` equals `ancestor` or is a strict descendant along wire label boundaries.
    fn is_same_or_descendant_of(&self, ancestor: &WireName) -> bool {
        self.0.len() >= ancestor.0.len()
            && self.0[self.0.len() - ancestor.0.len()..] == ancestor.0[..]
    }

    fn parent(&self) -> Option<Self> {
        self.0.split_first().map(|(_, rest)| Self(rest.to_vec()))
    }

    /// M18-1: RFC 6672 §2.2 — if `self` is a strict descendant of `dname_owner`, computes the
    /// required synthesized CNAME target `prefix + dname_target`. Returns `None` when `self` is
    /// not a strict descendant, `Some(None)` if the substituted name exceeds 255 wire octets, and
    /// `Some(Some(target))` otherwise.
    fn apply_dname(
        &self,
        dname_owner: &WireName,
        dname_target: &WireName,
    ) -> Option<Option<WireName>> {
        if self.0.len() <= dname_owner.0.len() || !self.is_same_or_descendant_of(dname_owner) {
            return None;
        }
        let prefix_len = self.0.len() - dname_owner.0.len();
        let mut labels = Vec::with_capacity(prefix_len + dname_target.0.len());
        labels.extend_from_slice(&self.0[..prefix_len]);
        labels.extend_from_slice(&dname_target.0);
        let wire_len = 1usize + labels.iter().map(|l| 1 + l.len()).sum::<usize>();
        if wire_len > 255 {
            return Some(None);
        }
        Some(Some(WireName(labels)))
    }

    /// Converts a DNS wire name to a validated hostname string (used for CNAME targets).
    fn to_hostname(&self) -> Option<String> {
        let mut out = String::new();
        for label in &self.0 {
            if !label
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            {
                return None;
            }
            if !out.is_empty() {
                out.push('.');
            }
            out.extend(label.iter().map(|b| char::from(*b)));
        }
        normalize_hostname(&out).ok()
    }
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> io::Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or(invalid("DNS offset overflow"))?;
        let data = self
            .bytes
            .get(self.pos..end)
            .ok_or(invalid("truncated DNS data"))?;
        self.pos = end;
        Ok(data)
    }
    fn u16(&mut self) -> io::Result<u16> {
        let s = self.take(2)?;
        Ok(u16::from_be_bytes([s[0], s[1]]))
    }
    fn u32(&mut self) -> io::Result<u32> {
        let s = self.take(4)?;
        Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
    }
    /// Parses an RFC 1035 / RFC 2181 §11 wire domain name (supporting compression pointers and
    /// arbitrary binary label octets while preserving exact label boundaries, enforcing the
    /// 255-octet wire length limit, and requiring every compression pointer to target a previously
    /// observed domain-name offset per RFC 1035 §4.1.4).
    fn wire_name(&mut self, valid_offsets: &mut BTreeSet<usize>) -> io::Result<WireName> {
        let mut cursor = self.pos;
        let mut resume = None;
        let mut hops = 0;
        let mut wire_len = 0usize;
        let mut labels: Vec<Vec<u8>> = Vec::new();
        loop {
            let n = *self.bytes.get(cursor).ok_or(invalid("missing DNS label"))?;
            if resume.is_none() {
                valid_offsets.insert(cursor);
            }
            if n & 0xc0 == 0xc0 {
                let low = *self
                    .bytes
                    .get(cursor + 1)
                    .ok_or(invalid("truncated DNS pointer"))?;
                let target = (usize::from(n & 63) << 8) | usize::from(low);
                hops += 1;
                if hops > 16 || target < 12 || target >= cursor || !valid_offsets.contains(&target)
                {
                    return Err(invalid("invalid DNS pointer"));
                }
                resume.get_or_insert(cursor + 2);
                cursor = target;
                continue;
            }
            if n > 63 {
                return Err(invalid("reserved DNS label encoding"));
            }
            cursor += 1;
            wire_len += 1;
            if wire_len > 255 {
                return Err(invalid("expanded DNS name exceeds limit"));
            }
            if n == 0 {
                self.pos = resume.unwrap_or(cursor);
                return Ok(WireName(labels));
            }
            let len = usize::from(n);
            wire_len += len;
            if wire_len > 255 {
                return Err(invalid("expanded DNS name exceeds limit"));
            }
            let end = cursor + len;
            let label = self
                .bytes
                .get(cursor..end)
                .ok_or(invalid("truncated DNS label"))?;
            labels.push(label.iter().map(u8::to_ascii_lowercase).collect());
            cursor = end;
        }
    }
    /// Parses and bounds-checks an uncompressed RFC 1035 / RFC 2181 §11 / RFC 3597 §4 wire
    /// domain name (such as DNAME target, NSEC Next Domain Name, RRSIG Signer's Name, TKEY
    /// Algorithm Name, or PRIVATEDNS prefix) within `self.pos..end`, returning its `WireName` and
    /// optionally recording each label offset as a valid RFC 1035 §4.1.4 compression-pointer target.
    fn uncompressed_wire_name(
        &mut self,
        end: usize,
        mut valid_offsets: Option<&mut BTreeSet<usize>>,
    ) -> io::Result<WireName> {
        let start = self.pos;
        let mut labels: Vec<Vec<u8>> = Vec::new();
        loop {
            if self.pos >= end {
                return Err(invalid("truncated uncompressed DNS name"));
            }
            if let Some(offsets) = valid_offsets.as_deref_mut() {
                offsets.insert(self.pos);
            }
            let n = self.bytes[self.pos];
            if n > 63 {
                return Err(invalid("invalid or compressed DNS label in RDATA"));
            }
            self.pos += 1;
            if n == 0 {
                break;
            }
            let next = self
                .pos
                .checked_add(usize::from(n))
                .ok_or(invalid("DNS offset overflow"))?;
            if next > end {
                return Err(invalid("truncated uncompressed DNS label"));
            }
            labels.push(
                self.bytes[self.pos..next]
                    .iter()
                    .map(u8::to_ascii_lowercase)
                    .collect(),
            );
            self.pos = next;
        }
        if self.pos - start > 255 {
            return Err(invalid("uncompressed DNS name exceeds 255 octets"));
        }
        Ok(WireName(labels))
    }
    /// Validates RFC 4034 §4.1.2 / RFC 5155 §3.2.1 NSEC/NSEC3 Type Bit Maps within `self.pos..end`.
    /// When `require_nsec_rrsig` is true (NSEC, RFC 4035 §2.3 & RFC 4470 §3), requires both the
    /// RRSIG (46) and NSEC (47) bits in window 0 to be set.
    fn validate_type_bit_maps(
        &mut self,
        end: usize,
        allow_empty: bool,
        require_nsec_rrsig: bool,
    ) -> io::Result<()> {
        if !allow_empty && self.pos >= end {
            return Err(invalid("empty NSEC type bit maps"));
        }
        let mut prev_window: Option<u8> = None;
        let mut has_nsec_rrsig = false;
        while self.pos < end {
            if end - self.pos < 2 {
                return Err(invalid("truncated NSEC type bit map header"));
            }
            let window = self.bytes[self.pos];
            let map_len = usize::from(self.bytes[self.pos + 1]);
            self.pos += 2;
            if map_len == 0 || map_len > 32 || end - self.pos < map_len {
                return Err(invalid("invalid NSEC type bit map length"));
            }
            if prev_window.is_some_and(|prev| window <= prev) {
                return Err(invalid("non-increasing NSEC type bit map window"));
            }
            prev_window = Some(window);
            let bitmap = &self.bytes[self.pos..self.pos + map_len];
            if bitmap[map_len - 1] == 0 {
                return Err(invalid("trailing zero octet in NSEC type bit map"));
            }
            // M15-2: RFC 4034 §4.1.2 (updated by RFC 9824 §7.1) & RFC 5155 §3.2.1 require
            // receivers to ignore any encountered pseudo-type bits rather than invalidating the RR.
            // RFC 4035 §2.3 & RFC 4470 §3: type 46 (RRSIG = 0x02) and type 47 (NSEC = 0x01) live
            // in window 0, octet 5.
            if window == 0 && map_len >= 6 && (bitmap[5] & 0x03) == 0x03 {
                has_nsec_rrsig = true;
            }
            self.pos += map_len;
        }
        if require_nsec_rrsig && !has_nsec_rrsig {
            return Err(invalid("NSEC bitmap missing mandatory RRSIG or NSEC bit"));
        }
        Ok(())
    }
}

fn base32hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'v' => Some(10 + (b - b'a')),
        _ => None,
    }
}

/// L20-1: Validates canonical unpadded RFC 4648 §3.5 Base32hex (whole-byte encoded length and
/// zero trailing padding bits) for NSEC3 hashed owner labels.
fn is_canonical_base32hex(label: &[u8]) -> bool {
    if label.len() < 2 || matches!(label.len() % 8, 1 | 3 | 6) {
        return false;
    }
    let Some(last) = label.last().and_then(|&b| base32hex_val(b)) else {
        return false;
    };
    if !label.iter().all(|&b| base32hex_val(b).is_some()) {
        return false;
    }
    let unused_bits = (label.len() * 5) % 8;
    let mask = (1u8 << unused_bits) - 1;
    (last & mask) == 0
}

fn read_u64_be(s: &[u8]) -> u64 {
    u64::from_be_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]])
}

/// Validates that `[left, right]` is an aligned perfect binary subtree rung under the MTL binary
/// rung strategy (`draft-kaizer-dnsop-ml-dsa-mtl-dnssec-05` §§5.1.1–5.1.2).
fn valid_mtl_rung_bounds(left: u64, right: u64, expected_height: Option<usize>) -> bool {
    if left > right {
        return false;
    }
    let span = right - left;
    if let Some(h) = expected_height {
        if h > 64 {
            return false;
        }
        let expected_span = if h == 64 { u64::MAX } else { (1u64 << h) - 1 };
        span == expected_span && (left & span) == 0
    } else if span == u64::MAX {
        left == 0
    } else {
        (span + 1).is_power_of_two() && (left & span) == 0
    }
}

/// M12-3, M13-1, M14-1 & M15-1: Validates MTL-ML-DSA-44 (IANA algorithm 19,
/// `draft-kaizer-dnsop-ml-dsa-mtl-dnssec-05` §§4 & 5.1) RRSIG signature framing. Because `query()`
/// does not advertise any SigTag EDNS extension, only full signatures (`MTL-Type = 0x01`) are
/// valid (standalone condensed `0x02` is rejected per draft-05 §4 & sigtag-ext-01 §6):
/// - Condensed prefix: 2-byte zero flags + 32 SID + 16 randomizer + 8 leaf + 8 left + 8 right +
///   2 sibling_count + `16 * sibling_count` sibling hashes, with `left <= leaf <= right` and
///   binary-rung bounds matching `sibling_count`.
/// - Signed ladder: 2-byte zero flags + matching 32-byte SID + 2-byte positive rung_count +
///   `32 * rung_count` valid rungs containing the target `(left, right)` + 4-byte underlying
///   signature length (`== 2420`) + exact 2420-byte ML-DSA-44 signature.
fn valid_mtl_mldsa44_sig(sig: &[u8]) -> bool {
    const CONDENSED_HDR: usize = 76;
    const LADDER_HDR: usize = 36; // 2 flags + 32 SID + 2 rung_count
    const MLDSA44_SIG: usize = 2420;
    if sig.len() < 1 + CONDENSED_HDR || sig[0] != 1 {
        return false;
    }
    // Condensed signature flags (bytes 1..3) MUST be 0x0000.
    if sig[1] != 0 || sig[2] != 0 {
        return false;
    }
    let leaf_index = read_u64_be(&sig[51..59]);
    let target_left = read_u64_be(&sig[59..67]);
    let target_right = read_u64_be(&sig[67..75]);
    let sibling_count = usize::from(u16::from_be_bytes([sig[75], sig[76]]));
    if leaf_index < target_left
        || leaf_index > target_right
        || !valid_mtl_rung_bounds(target_left, target_right, Some(sibling_count))
    {
        return false;
    }
    let Some(siblings_bytes) = sibling_count.checked_mul(16) else {
        return false;
    };
    let Some(condensed_end) = (1 + CONDENSED_HDR).checked_add(siblings_bytes) else {
        return false;
    };
    let Some(ladder) = sig.get(condensed_end..) else {
        return false;
    };
    if ladder.len() < LADDER_HDR {
        return false;
    }
    // Signed ladder flags (bytes 0..2) MUST be 0x0000, and SID (bytes 2..34) MUST match
    // the condensed signature SID (sig[3..35]) per §5.1.2.
    if ladder[0] != 0 || ladder[1] != 0 || ladder[2..34] != sig[3..35] {
        return false;
    }
    let rung_count = usize::from(u16::from_be_bytes([ladder[34], ladder[35]]));
    if rung_count == 0 {
        return false;
    }
    let Some(rungs_bytes) = rung_count.checked_mul(32) else {
        return false;
    };
    let Some(sig_len_off) = LADDER_HDR.checked_add(rungs_bytes) else {
        return false;
    };
    let Some(sig_len_bytes) = ladder.get(sig_len_off..sig_len_off + 4) else {
        return false;
    };
    let underlying_len = u32::from_be_bytes([
        sig_len_bytes[0],
        sig_len_bytes[1],
        sig_len_bytes[2],
        sig_len_bytes[3],
    ]) as usize;
    if underlying_len != MLDSA44_SIG
        || !sig_len_off
            .checked_add(4 + MLDSA44_SIG)
            .is_some_and(|total| ladder.len() == total)
    {
        return false;
    }
    // L18-5: Under draft-kaizer-dnsop-ml-dsa-mtl-dnssec-05 §1.3 binary rung strategy, rungs must
    // tile `0..N-1` contiguously with strictly decreasing power-of-two subtree sizes.
    let mut found_target = false;
    let mut prev: Option<(u64, u64)> = None;
    for rung in ladder[LADDER_HDR..sig_len_off].as_chunks::<32>().0 {
        let r_left = read_u64_be(&rung[0..8]);
        let r_right = read_u64_be(&rung[8..16]);
        if !valid_mtl_rung_bounds(r_left, r_right, None) {
            return false;
        }
        let r_span = r_right - r_left;
        match prev {
            None => {
                if r_left != 0 {
                    return false;
                }
            }
            Some((prev_right, prev_span)) => {
                if prev_right.checked_add(1) != Some(r_left) || r_span >= prev_span {
                    return false;
                }
            }
        }
        prev = Some((r_right, r_span));
        if r_left == target_left && r_right == target_right {
            found_target = true;
        }
    }
    found_target
}

/// M14-5: RFC 6895 §3.1 — RRTYPE values that are reserved, QTYPEs, or Meta-TYPEs (`0`, `41` OPT,
/// `128..=255` QTYPE/Meta-TYPE range including NXNAME/TKEY/TSIG/IXFR/AXFR/MAILB/MAILA/ANY, and
/// `65535`) cannot constitute signed zone RRsets.
fn is_non_data_rrtype(t: u16) -> bool {
    matches!(t, 0 | 41 | 128..=255 | 65535)
}

/// M13-2: Validates ITU-T X.690 §8.19.2 BER Object Identifier content octets (non-empty
/// sequence of minimally-encoded base-128 subidentifiers with no leading 0x80 and a final
/// terminating octet whose high bit is clear).
fn valid_ber_oid(oid: &[u8]) -> bool {
    if oid.is_empty() {
        return false;
    }
    let mut start_of_subid = true;
    for &b in oid {
        if start_of_subid && b == 0x80 {
            return false;
        }
        start_of_subid = (b & 0x80) == 0;
    }
    start_of_subid
}

/// Shared signature-length & prefix validator for DNSSEC `RRSIG` (type 46) and legacy `SIG`
/// (type 24). Callers enforce separate algorithm eligibility (e.g. RSA/MD5 alg 1 is allowed only
/// on legacy `SIG`, not `RRSIG`).
fn valid_dnssec_sig_payload(
    bytes: &[u8],
    sig_start: usize,
    sig_end: usize,
    algorithm: u8,
    valid_offsets: &mut BTreeSet<usize>,
) -> bool {
    let sig = &bytes[sig_start..sig_end];
    let sig_len = sig.len();
    match algorithm {
        1 | 5 | 7 | 8 => (64..=512).contains(&sig_len),
        // M14-4: RFC 2536 §§2–3 & RFC 5155 §2 — DSA key-size parameter T permits only 0..=8.
        3 | 6 => sig_len == 41 && sig[0] <= 8,
        10 => (128..=512).contains(&sig_len),
        12 | 13 | 15 | 17 | 23 => sig_len == 64,
        14 => sig_len == 96,
        16 => sig_len == 114,
        18 => sig_len == 2420,
        19 => valid_mtl_mldsa44_sig(sig),
        253 => {
            // RFC 4034 Appendix A.1.1 & L17-3: PRIVATEDNS uncompressed wire name (recording label
            // offsets as valid compression targets per RFC 1035 §4.1.4) + non-empty signature.
            let mut p = Reader {
                bytes,
                pos: sig_start,
            };
            p.uncompressed_wire_name(sig_end, Some(valid_offsets))
                .is_ok()
                && p.pos < sig_end
        }
        254 => {
            // RFC 4034 Appendix A.1.1 PRIVATEOID: 1-byte length + valid BER OID + non-empty sig.
            sig.first()
                .copied()
                .map(usize::from)
                .is_some_and(|oid_len| {
                    oid_len > 0 && sig_len > 1 + oid_len && valid_ber_oid(&sig[1..1 + oid_len])
                })
        }
        _ => sig_len >= 1,
    }
}

/// M16-2 & M17-2: Validates RFC 3110 §§2–3 / RFC 5702 §§2.1–2.2 RSA public key framing inside
/// KEY/DNSKEY RDATA: minimal exponent length encoding, exponent in 1..=512 octets (<= 4096 bits),
/// modulus with at least `min_bits` significant bits and at most 4096 bits (<= 512 octets), and
/// no leading zero octets in either integer.
fn valid_rsa_key(key: &[u8], min_bits: usize) -> bool {
    let Some(&first) = key.first() else {
        return false;
    };
    let (exp_len, hdr_len) = if first == 0 {
        if key.len() < 3 {
            return false;
        }
        let len = usize::from(u16::from_be_bytes([key[1], key[2]]));
        if !(256..=512).contains(&len) {
            return false;
        }
        (len, 3usize)
    } else {
        (usize::from(first), 1usize)
    };
    let Some(mod_off) = hdr_len.checked_add(exp_len) else {
        return false;
    };
    let Some(mod_len) = key.len().checked_sub(mod_off) else {
        return false;
    };
    let min_mod = min_bits.div_ceil(8);
    // L18-4, L19-4 & L20-2: RFC 3110 §3 & RFC 8017 §3.1 require odd RSA modulus (LSB == 1) with
    // at least `min_bits` significant bits and an odd RSA public exponent `3 <= e < n`.
    if !(min_mod..=512).contains(&mod_len)
        || key[hdr_len] == 0
        || key[mod_off] == 0
        || (key[mod_off - 1] & 1) != 1
        || (exp_len == 1 && key[hdr_len] < 3)
        || (key[key.len() - 1] & 1) != 1
        || mod_len * 8 - (key[mod_off].leading_zeros() as usize) < min_bits
    {
        return false;
    }
    let exp = &key[hdr_len..mod_off];
    let modulus = &key[mod_off..];
    exp.len() < modulus.len() || (exp.len() == modulus.len() && exp < modulus)
}

/// Validates RFC 2539 §2 Diffie-Hellman public key framing inside KEY RDATA (algorithm 2).
fn valid_dh_key(key: &[u8]) -> bool {
    let mut p = Reader { bytes: key, pos: 0 };
    let Ok(prime_len) = p.u16().map(usize::from) else {
        return false;
    };
    if prime_len == 0 || (3..=15).contains(&prime_len) || p.take(prime_len).is_err() {
        return false;
    }
    let Ok(gen_len) = p.u16().map(usize::from) else {
        return false;
    };
    if (prime_len >= 16 && gen_len == 0) || p.take(gen_len).is_err() {
        return false;
    }
    let Ok(pub_len) = p.u16().map(usize::from) else {
        return false;
    };
    pub_len > 0 && p.take(pub_len).is_ok() && p.pos == key.len()
}

/// M15-5: Validates public-key payload framing for KEY (type 25) and DNSKEY (type 48) across
/// defined IANA algorithms (RFC 2535 §3, RFC 2536 §2, RFC 2539 §2, RFC 3110 §2, RFC 4034 §2,
/// RFC 5702 §2, RFC 5933, RFC 6605, RFC 8080, RFC 9558, RFC 9563, ML-DSA-44 / MTL-ML-DSA-44).
fn valid_dnssec_key_payload(
    bytes: &[u8],
    key_start: usize,
    key_end: usize,
    algorithm: u8,
    valid_offsets: &mut BTreeSet<usize>,
) -> bool {
    let key = &bytes[key_start..key_end];
    match algorithm {
        1 | 5 | 7 | 8 => valid_rsa_key(key, 512),
        2 => valid_dh_key(key),
        // RFC 2536 §2 & RFC 5155 §2: 1-octet T (0..=8) + 20-octet Q + 3 * (64 + 8*T) (P, G, Y).
        3 | 6 => !key.is_empty() && key[0] <= 8 && key.len() == 213 + 24 * usize::from(key[0]),
        10 => valid_rsa_key(key, 1024),
        12 | 13 | 17 | 23 => key.len() == 64,
        14 => key.len() == 96,
        15 => key.len() == 32,
        16 => key.len() == 57,
        18 | 19 => key.len() == 1312,
        253 => {
            // RFC 4034 Appendix A.1.1 & L17-3: record PRIVATEDNS prefix offsets.
            let mut p = Reader {
                bytes,
                pos: key_start,
            };
            p.uncompressed_wire_name(key_end, Some(valid_offsets))
                .is_ok()
                && p.pos < key_end
        }
        254 => key
            .first()
            .copied()
            .map(usize::from)
            .is_some_and(|oid_len| {
                oid_len > 0 && key.len() > 1 + oid_len && valid_ber_oid(&key[1..1 + oid_len])
            }),
        _ => !key.is_empty(),
    }
}

/// L17-4, M18-2, L18-1, M19-4, L19-1 & L19-2: Validates RFC 4034 §§3.1.3/3.1.7, RFC 4035
/// §§2.2/5.3.1, RFC 4592 §4.1 & RFC 5155 §§3/4 signer-zone placement and label bounds for RRSIG
/// and zone SIG.
fn valid_sig_signer_and_labels(
    owner: &WireName,
    signer: &WireName,
    type_covered: u16,
    labels: usize,
) -> bool {
    if !owner.is_same_or_descendant_of(signer) || labels > owner.rrsig_label_count() {
        return false;
    }
    // L19-1: The reduced `rrsig_label_count()` lower bound applies only to an asterisk-named zone
    // apex itself (`owner == signer`); strict descendants must retain all labels of `signer`.
    let min_labels = if owner == signer {
        signer.rrsig_label_count()
    } else {
        signer.0.len()
    };
    if labels < min_labels {
        return false;
    }
    match type_covered {
        // M19-4 & Claude L19-1: Zone-apex-only signed RRsets (NS, SOA, DNSKEY, NSEC3PARAM, CDS,
        // CDNSKEY) must be signed by their own owner zone.
        2 | 6 | 48 | 51 | 59 | 60 => owner == signer,
        // Parent-zone delegation signer record (DS) must be signed by a strict ancestor zone.
        43 => owner != signer,
        // M18-2, L19-2 & L20-1: NSEC3 lives directly at `<canonical-base32hex-hash>.<zone-apex>`
        // (RFC 5155 §§3, 7.1 & RFC 4648 §3.5).
        50 => {
            owner.parent().as_ref() == Some(signer)
                && labels == owner.0.len()
                && owner.0.first().is_some_and(|l| is_canonical_base32hex(l))
        }
        _ => true,
    }
}

enum Data {
    Address(Ipv4Addr),
    Alias(WireName),
    /// Permitted DNSSEC metadata (RRSIG, NSEC, NSEC3, and legacy SIG, KEY, NXT) that may coexist
    /// with a CNAME (RFC 2181 §10.1, RFC 2535 §2.3.5 & RFC 4035 §2.5).
    Dnssec,
    /// Any other class IN answer record, such as AAAA, TXT, or MX.
    Other,
}
struct Record {
    owner: WireName,
    ttl: u32,
    data: Data,
}

pub(super) fn parse(bytes: &[u8], name: &str, id: u16) -> io::Result<Answer> {
    if bytes.len() > MAX_MESSAGE {
        return Err(invalid("oversized DNS message"));
    }
    let qname = WireName::from_hostname(name);
    let mut r = Reader { bytes, pos: 0 };
    if r.u16()? != id {
        return Err(invalid("DNS transaction ID mismatch"));
    }
    let flags = r.u16()?;
    if flags & 0x8000 == 0 || flags & 0x7a40 != 0 {
        return Err(invalid("invalid or truncated DNS response"));
    }
    if r.u16()? != 1 {
        return Err(invalid("expected one DNS question"));
    }
    let answers = usize::from(r.u16()?);
    let authority = usize::from(r.u16()?);
    let additional = usize::from(r.u16()?);
    let mut valid_offsets: BTreeSet<usize> = BTreeSet::new();
    if r.wire_name(&mut valid_offsets)? != qname || r.u16()? != 1 || r.u16()? != 1 {
        return Err(invalid("DNS question mismatch"));
    }
    // L18-6: Allow RCODE 2 (SERVFAIL) through the RR loop so OPT extended RCODEs (RFC 6891 §6.1.3)
    // are checked before returning `WouldBlock("DNS SERVFAIL")`.
    match flags & 15 {
        0 | 2 | 3 => (),
        _ => return Err(invalid("DNS error response")),
    }
    let count = answers + authority + additional;
    if count > 1024 {
        return Err(invalid("excessive DNS record count"));
    }
    let mut records = Vec::new();
    let mut cname_owners: BTreeMap<(u16, WireName), WireName> = BTreeMap::new();
    let mut dname_owners: BTreeMap<(u16, WireName), (WireName, u32)> = BTreeMap::new();
    let mut cds_delete_state: BTreeMap<(u16, WireName), bool> = BTreeMap::new();
    let mut non_dnssec_non_cname_owners: BTreeSet<(u16, WireName)> = BTreeSet::new();
    let mut dname_excluded_owners: BTreeSet<(u16, WireName)> = BTreeSet::new();
    let mut any_in_owners: BTreeSet<WireName> = BTreeSet::new();
    let mut auth_nsec3_owners: BTreeSet<WireName> = BTreeSet::new();
    let mut auth_rrsig_nsec3_owners: Vec<WireName> = Vec::new();
    let mut authority_soa = false;
    let mut authority_ns = false;
    let mut opt = false;
    let mut tkey = false;
    for index in 0..count {
        let owner = r.wire_name(&mut valid_offsets)?;
        let kind = r.u16()?;
        let class = r.u16()?;
        let raw_ttl = r.u32()?;
        let ttl = if raw_ttl > i32::MAX as u32 {
            0
        } else {
            raw_ttl
        };
        let len = usize::from(r.u16()?);
        let start = r.pos;
        let data = r.take(len)?;
        if matches!(kind, 0 | 251..=255 | 65535) {
            return Err(invalid("invalid DNS record type"));
        }
        if kind == 41 {
            if opt || index < answers + authority || !owner.is_root() || raw_ttl >> 24 != 0 {
                return Err(invalid("invalid OPT or extended DNS error"));
            }
            opt = true;
            let mut options = Reader {
                bytes: data,
                pos: 0,
            };
            while options.pos < data.len() {
                options.u16()?;
                let len = options.u16()? as usize;
                options.take(len)?;
            }
            continue;
        }
        // L16-2, M17-1 & L17-2: RFC 2930 §§2, 2.6, 3 & 5.1 TKEY — at most one spontaneous
        // Additional key-deletion notification (mode 5) per response; class (ANY=255 recommended),
        // TTL, and independent TKEY error codes are ignored and never prove DNS-name existence.
        if kind == 249 {
            if tkey || index < answers + authority {
                return Err(invalid("invalid or duplicate TKEY record"));
            }
            tkey = true;
            let mut check = Reader { bytes, pos: start };
            check.uncompressed_wire_name(r.pos, Some(&mut valid_offsets))?;
            check.take(8)?; // Inception + Expiration
            let mode = check.u16()?;
            let _tkey_err = check.u16()?;
            let key_size = usize::from(check.u16()?);
            check.take(key_size)?;
            let other_size = usize::from(check.u16()?);
            check.take(other_size)?;
            if check.pos != r.pos || mode != 5 {
                return Err(invalid("invalid or unexpected TKEY RDATA"));
            }
            continue;
        }
        // M15-3 & M16-1: RFC 8945 §5.3 & RFC 2931 §3.1 — `query()` always sends an unsigned A
        // query, so any unsolicited TSIG (type 250) in a response is invalid (and can never
        // coexist with SIG(0)).
        if kind == 250 {
            return Err(invalid("unsolicited TSIG record"));
        }
        // M13-4, M14-3, M14-5, M15-3, M15-4 & L17-4: Handle SIG (type 24) before class filtering
        // so SIG(0) (`type_covered == 0`, RFC 2931 §§3–3.2) is validated across all classes as the
        // final Additional RR (never coexisting with TSIG or proving DNS-name existence), and zone
        // SIG is structurally validated regardless of class (including signer-zone ancestry).
        if kind == 24 {
            let mut check = Reader { bytes, pos: start };
            if len < 18 {
                return Err(invalid("invalid SIG RDLENGTH"));
            }
            let hdr = check.take(18)?;
            let type_covered = u16::from_be_bytes([hdr[0], hdr[1]]);
            let algorithm = hdr[2];
            let labels = usize::from(hdr[3]);
            if type_covered == 0 {
                if index != count - 1
                    || index < answers + authority
                    || labels != 0
                    || matches!(algorithm, 0 | 2 | 4 | 9 | 11 | 123..=252 | 255)
                {
                    return Err(invalid("invalid SIG(0) record"));
                }
                check.wire_name(&mut valid_offsets)?;
                if check.pos >= r.pos
                    || !valid_dnssec_sig_payload(
                        bytes,
                        check.pos,
                        r.pos,
                        algorithm,
                        &mut valid_offsets,
                    )
                {
                    return Err(invalid("invalid SIG(0) signature length"));
                }
                continue;
            }
            if matches!(class, 0 | 254 | 255 | 65535) {
                return Err(invalid("invalid DNS record class"));
            }
            if is_non_data_rrtype(type_covered)
                || matches!(type_covered, 24 | 46)
                || matches!(algorithm, 0 | 2 | 4 | 9 | 11 | 123..=252 | 255)
                || labels > owner.rrsig_label_count()
            {
                return Err(invalid("invalid SIG header"));
            }
            let signer = check.wire_name(&mut valid_offsets)?;
            if !valid_sig_signer_and_labels(&owner, &signer, type_covered, labels) {
                return Err(invalid("invalid SIG signer"));
            }
            if check.pos >= r.pos
                || !valid_dnssec_sig_payload(bytes, check.pos, r.pos, algorithm, &mut valid_offsets)
            {
                return Err(invalid("invalid SIG signature length"));
            }
        }
        if matches!(class, 0 | 254 | 255 | 65535) {
            return Err(invalid("invalid DNS record class"));
        }
        let mut rrsig_type_covered: Option<u16> = None;
        let mut cname_target: Option<WireName> = None;
        if class == 1 {
            match kind {
                1 if len != 4 => return Err(invalid("invalid A RDLENGTH")),
                28 if len != 16 => return Err(invalid("invalid AAAA RDLENGTH")),
                _ => {}
            }
        }
        // M15-4: Class-independent wire validation for compressible RDATA types (RFC 1035 §3.3 &
        // RFC 3597 §4) and DNSSEC / legacy DNSSEC record types (KEY, NXT, DS, RRSIG, NSEC, DNSKEY,
        // NSEC3; SIG=24 handled above).
        match kind {
            // M11-4 & M12-5: Validate and record compression targets for ALL RFC 1035 §3.3 and
            // RFC 3597 §4 compressible RDATA types (NS, MD, MF, CNAME, SOA, MB, MG, MR, PTR,
            // MINFO, MX, RP, AFSDB, RT, PX, NXT, SRV, NAPTR; SIG=24 handled above).
            2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 12 | 14 | 15 | 17 | 18 | 21 | 26 | 30 | 33 | 35 => {
                let mut check = Reader { bytes, pos: start };
                let exact_end = match kind {
                    15 | 18 | 21 => {
                        check.u16()?;
                        check.wire_name(&mut valid_offsets)?;
                        true
                    }
                    26 => {
                        check.u16()?;
                        check.wire_name(&mut valid_offsets)?;
                        check.wire_name(&mut valid_offsets)?;
                        true
                    }
                    30 => {
                        // M13-3, M14-2 & M15-2: RFC 2535 §5.2 NXT: compressible next domain name
                        // + 4..=16 byte type bitmap with reserved alternate-format bit 0 (0x80)
                        // clear, mandatory bit 30 (NXT, octet 3 mask 0x02) set, and no trailing
                        // zero octets.
                        check.wire_name(&mut valid_offsets)?;
                        let map_len = r
                            .pos
                            .checked_sub(check.pos)
                            .ok_or(invalid("invalid NXT RDLENGTH"))?;
                        if !(4..=16).contains(&map_len) {
                            return Err(invalid("invalid NXT type bit map length"));
                        }
                        let bitmap = &bytes[check.pos..r.pos];
                        if (bitmap[0] & 0x80) != 0
                            || bitmap[map_len - 1] == 0
                            || (bitmap[3] & 0x02) == 0
                        {
                            return Err(invalid("invalid NXT type bit map"));
                        }
                        false
                    }
                    33 => {
                        check.take(6)?;
                        check.wire_name(&mut valid_offsets)?;
                        true
                    }
                    35 => {
                        // RFC 2915 §4 / RFC 3597 §4 NAPTR: order(2) + pref(2) + 3 char-strings
                        // (flags, services, regexp) + replacement domain name.
                        check.u16()?;
                        check.u16()?;
                        for _ in 0..3 {
                            let slen = usize::from(check.take(1)?[0]);
                            if check.pos + slen > r.pos {
                                return Err(invalid("truncated NAPTR character-string"));
                            }
                            check.take(slen)?;
                        }
                        check.wire_name(&mut valid_offsets)?;
                        true
                    }
                    14 | 17 => {
                        check.wire_name(&mut valid_offsets)?;
                        check.wire_name(&mut valid_offsets)?;
                        true
                    }
                    _ => {
                        let parsed_name = check.wire_name(&mut valid_offsets)?;
                        if kind == 6 {
                            // L8-2 & L9-2: RFC 1035 §8 / RFC 5322 permits literal dots, `+`,
                            // and general mailbox octets inside SOA RNAME labels.
                            check.wire_name(&mut valid_offsets)?;
                            check.take(20)?;
                        }
                        if kind == 5 {
                            cname_target = Some(parsed_name);
                        }
                        true
                    }
                };
                if exact_end && check.pos != r.pos {
                    return Err(invalid("invalid name or compressible RR RDLENGTH"));
                }
                if class == 1 && index >= answers && index < answers + authority {
                    if kind == 6 {
                        authority_soa = true;
                    } else if kind == 2 {
                        authority_ns = true;
                    }
                }
            }
            // M20-4: RFC 1035 §3.3.14 TXT (class-independent): one or more length-prefixed
            // character-strings filling exact RDLENGTH.
            16 => {
                if len == 0 {
                    return Err(invalid("empty TXT RDATA"));
                }
                let mut check = Reader { bytes, pos: start };
                while check.pos < r.pos {
                    let slen = usize::from(check.take(1)?[0]);
                    if r.pos - check.pos < slen {
                        return Err(invalid("truncated TXT character-string"));
                    }
                    check.take(slen)?;
                }
            }
            // M15-5 & M16-3: RFC 2535 §3 KEY (class-independent): 2-byte flags + non-zero protocol
            // + algorithm (rejecting reserved INDIRECT=252) + NOKEY empty payload or
            // algorithm-valid public key.
            25 => {
                if len < 4 {
                    return Err(invalid("invalid KEY RDLENGTH"));
                }
                let key_flags = u16::from_be_bytes([data[0], data[1]]);
                let protocol = data[2];
                let alg = data[3];
                if protocol == 0 {
                    return Err(invalid("invalid KEY protocol"));
                }
                if key_flags & 0xc000 == 0xc000 {
                    if len != 4 || matches!(alg, 4 | 9 | 11 | 123..=252 | 255) {
                        return Err(invalid("invalid NOKEY KEY RDATA"));
                    }
                } else if matches!(alg, 0 | 4 | 9 | 11 | 123..=252 | 255)
                    || !valid_dnssec_key_payload(bytes, start + 4, r.pos, alg, &mut valid_offsets)
                {
                    return Err(invalid("invalid KEY RDATA"));
                }
            }
            // RFC 2230 §3 KX (class-independent): 2-byte preference + uncompressed exchange name
            // recording label offsets as valid RFC 1035 §4.1.4 pointer targets.
            36 => {
                if len < 3 {
                    return Err(invalid("invalid KX RDLENGTH"));
                }
                let mut check = Reader { bytes, pos: start };
                check.u16()?;
                check.uncompressed_wire_name(r.pos, Some(&mut valid_offsets))?;
                if check.pos != r.pos {
                    return Err(invalid("invalid KX RDLENGTH"));
                }
            }
            // RFC 6672 §§2.4 & 3.1, M17-3, M19-1 & M19-2: DNAME (class-independent singleton):
            // single uncompressed domain name whose label offsets remain valid pointer targets;
            // conflicting targets at the same `(class, owner)` fail, and minimum TTL is retained.
            39 => {
                let mut check = Reader { bytes, pos: start };
                let target = check.uncompressed_wire_name(r.pos, Some(&mut valid_offsets))?;
                if check.pos != r.pos {
                    return Err(invalid("invalid DNAME RDLENGTH"));
                }
                match dname_owners.entry((class, owner.clone())) {
                    std::collections::btree_map::Entry::Vacant(e) => {
                        e.insert((target, ttl));
                    }
                    std::collections::btree_map::Entry::Occupied(mut e) => {
                        let (prev_target, prev_ttl) = e.get_mut();
                        if *prev_target != target {
                            return Err(invalid("conflicting DNAME records"));
                        }
                        *prev_ttl = (*prev_ttl).min(ttl);
                    }
                }
            }
            // M9-3, M10-3, M11-1, M12-1, M12-2 & RFC 7344 / RFC 8078 §4 / L19-3: IANA DS / CDS
            // digest lengths and algorithm eligibility (permitting singleton RFC 8078 §4 all-zero
            // CDS deletion record `[0, 0, 0, 0, 0]` on type 59).
            43 | 59 => {
                if len < 5 {
                    return Err(invalid("invalid DS RDLENGTH"));
                }
                let is_cds_delete = kind == 59 && data == [0, 0, 0, 0, 0];
                if !is_cds_delete {
                    let alg = data[2];
                    let digest_type = data[3];
                    let digest_len = len - 4;
                    let valid = !matches!(alg, 0 | 1 | 2 | 4 | 9 | 11 | 123..=252 | 255)
                        && match digest_type {
                            0 | 128..=252 => false,
                            1 => digest_len == 20,
                            2 | 3 | 5 | 6 => digest_len == 32,
                            4 => digest_len == 48,
                            _ => digest_len >= 1,
                        };
                    if !valid {
                        return Err(invalid("invalid DS algorithm or digest length"));
                    }
                }
                if kind == 59
                    && cds_delete_state
                        .insert((class, owner.clone()), is_cds_delete)
                        .is_some_and(|prev| prev != is_cds_delete)
                {
                    return Err(invalid(
                        "CDS/CDNSKEY deletion record cannot coexist with ordinary CDS/CDNSKEY",
                    ));
                }
            }
            // M9-3..M19-4 & L19-1..L19-2: Class-independent RRSIG validation (RFC 4034 §3).
            46 => {
                let mut check = Reader { bytes, pos: start };
                if len < 18 {
                    return Err(invalid("invalid RRSIG RDLENGTH"));
                }
                let hdr = check.take(18)?;
                let type_covered = u16::from_be_bytes([hdr[0], hdr[1]]);
                let algorithm = hdr[2];
                let labels = usize::from(hdr[3]);
                if is_non_data_rrtype(type_covered)
                    || type_covered == 46
                    || matches!(algorithm, 0 | 1 | 2 | 4 | 9 | 11 | 123..=252 | 255)
                {
                    return Err(invalid("invalid RRSIG header"));
                }
                let signer = check.uncompressed_wire_name(r.pos, Some(&mut valid_offsets))?;
                if !valid_sig_signer_and_labels(&owner, &signer, type_covered, labels) {
                    return Err(invalid("invalid RRSIG signer"));
                }
                if !valid_dnssec_sig_payload(bytes, check.pos, r.pos, algorithm, &mut valid_offsets)
                {
                    return Err(invalid("invalid RRSIG signature length"));
                }
                if class == 1 {
                    rrsig_type_covered = Some(type_covered);
                }
            }
            // M8-5, M10-6 & M15-2: RFC 4034 §4.1 / RFC 4035 §2.3 / RFC 4470 §3 — validate NSEC
            // Next Domain Name (recording its label offsets) and Type Bit Maps including mandatory
            // RRSIG + NSEC bits.
            47 => {
                let mut check = Reader { bytes, pos: start };
                check.uncompressed_wire_name(r.pos, Some(&mut valid_offsets))?;
                check.validate_type_bit_maps(r.pos, false, true)?;
            }
            // RFC 4034 §2 DNSKEY & RFC 7344 §3.2 / RFC 8078 §4 / L18-2 / L19-3 CDNSKEY
            // (class-independent): identical wire layout plus singleton RFC 8078 §4 deletion record.
            48 | 60 => {
                if len < 5 {
                    return Err(invalid("invalid DNSKEY RDLENGTH"));
                }
                let key_flags = u16::from_be_bytes([data[0], data[1]]);
                let protocol = data[2];
                let alg = data[3];
                let is_cdnskey_delete =
                    kind == 60 && key_flags == 0 && protocol == 3 && alg == 0 && data[4..] == [0];
                if !is_cdnskey_delete
                    && (protocol != 3
                        || matches!(alg, 0 | 1 | 2 | 4 | 9 | 11 | 123..=252 | 255)
                        || !valid_dnssec_key_payload(
                            bytes,
                            start + 4,
                            r.pos,
                            alg,
                            &mut valid_offsets,
                        ))
                {
                    return Err(invalid("invalid DNSKEY RDATA"));
                }
                if kind == 60
                    && cds_delete_state
                        .insert((class, owner.clone()), is_cdnskey_delete)
                        .is_some_and(|prev| prev != is_cdnskey_delete)
                {
                    return Err(invalid(
                        "CDS/CDNSKEY deletion record cannot coexist with ordinary CDS/CDNSKEY",
                    ));
                }
            }
            // M9-3, M10-4, M11-3 & M15-2: RFC 5155 §§3.1.2, 3.2 & 10.1 — validate NSEC3 hash
            // algorithm, defined flags only (bits 0–6 must be zero), salt, hash length,
            // Base32hex hashed owner label, and Type Bit Maps.
            50 => {
                let mut check = Reader { bytes, pos: start };
                if len < 6 {
                    return Err(invalid("invalid NSEC3 RDLENGTH"));
                }
                let header = check.take(5)?;
                let hash_alg = header[0];
                let nsec3_flags = header[1];
                let salt_len = usize::from(header[4]);
                if hash_alg == 0 || nsec3_flags & !0x01 != 0 || r.pos - check.pos < salt_len + 1 {
                    return Err(invalid("invalid NSEC3 header or truncated salt"));
                }
                check.take(salt_len)?;
                let hash_len = usize::from(check.take(1)?[0]);
                let valid_hash = match hash_alg {
                    1 => hash_len == 20,
                    _ => hash_len >= 1,
                };
                if !valid_hash || r.pos - check.pos < hash_len {
                    return Err(invalid("invalid NSEC3 hash length"));
                }
                let expected_owner_chars = (hash_len * 8).div_ceil(5);
                if owner
                    .0
                    .first()
                    .is_none_or(|l| l.len() != expected_owner_chars || !is_canonical_base32hex(l))
                {
                    return Err(invalid("invalid NSEC3 owner hash label"));
                }
                check.take(hash_len)?;
                check.validate_type_bit_maps(r.pos, true, false)?;
            }
            // M19-3 & M20-2: RFC 5155 §§4 & 4.1.2 NSEC3PARAM (class-independent): hash_alg(1, != 0)
            // + flags(1, nonzero ignored by receivers per §4.1.2) + iterations(2) + salt_len(1) +
            // exact `salt_len` salt octets.
            51 => {
                if len < 5 {
                    return Err(invalid("invalid NSEC3PARAM RDLENGTH"));
                }
                let hash_alg = data[0];
                let salt_len = usize::from(data[4]);
                if hash_alg == 0 || len != 5 + salt_len {
                    return Err(invalid("invalid NSEC3PARAM RDATA"));
                }
            }
            // L19-5 & M20-3: RFC 9460 §§2.2 & 7 SVCB (64) & HTTPS (65): SvcPriority(2) +
            // uncompressed TargetName (recording label offsets) + strictly increasing SvcParams
            // with defined fixed/aligned parameter lengths (no-default-alpn=2, port=3, ipv4hint=4,
            // ipv6hint=6).
            64 | 65 => {
                if len < 3 {
                    return Err(invalid("invalid SVCB/HTTPS RDLENGTH"));
                }
                let mut check = Reader { bytes, pos: start };
                check.u16()?; // SvcPriority
                check.uncompressed_wire_name(r.pos, Some(&mut valid_offsets))?;
                let mut prev_key: Option<u16> = None;
                while check.pos < r.pos {
                    if r.pos - check.pos < 4 {
                        return Err(invalid("truncated SVCB/HTTPS SvcParam header"));
                    }
                    let param_key = check.u16()?;
                    let param_len = usize::from(check.u16()?);
                    let valid_param = match param_key {
                        2 => param_len == 0,
                        3 => param_len == 2,
                        4 => param_len > 0 && param_len.is_multiple_of(4),
                        6 => param_len > 0 && param_len.is_multiple_of(16),
                        _ => true,
                    };
                    if prev_key.is_some_and(|prev| param_key <= prev)
                        || r.pos - check.pos < param_len
                        || !valid_param
                    {
                        return Err(invalid("invalid SVCB/HTTPS SvcParam"));
                    }
                    prev_key = Some(param_key);
                    check.take(param_len)?;
                }
            }
            _ => {}
        }
        // L18-3 & M20-1: Track CNAME coexistence and DNAME descendant exclusion class-independently
        // across ALL three sections (OPT, TKEY, and SIG(0) already continued above). Unlike CNAME,
        // DNAME subtree exclusion also forbids legacy KEY (type 25) beneath a DNAME owner.
        if kind == 5 {
            let target = cname_target
                .as_ref()
                .ok_or(invalid("invalid CNAME RDATA"))?;
            if cname_owners
                .insert((class, owner.clone()), target.clone())
                .is_some_and(|prev| &prev != target)
            {
                return Err(invalid("conflicting CNAME records"));
            }
        } else {
            if !matches!(kind, 24 | 25 | 30 | 46 | 47 | 50) {
                non_dnssec_non_cname_owners.insert((class, owner.clone()));
            }
            if !matches!(kind, 24 | 30 | 46 | 47 | 50) {
                dname_excluded_owners.insert((class, owner.clone()));
            }
        }
        if class == 1 {
            // M-1, M7-1, M7-2, R3-4, R4-9, R5-7, L9-4, M10-4 & M11-2: Record every class-IN owner
            // across Answer, Authority, and Additional (OPT/TKEY/SIG(0) skipped above) so NXDOMAIN
            // is rejected whenever any record exists at or below the denied terminal name. Per RFC
            // 5155 §7.2.8, validated Authority NSEC3 proof records (and Authority RRSIGs covering a
            // validated Authority NSEC3 at the exact same owner in this message) establish only
            // their parent zone apex, never the synthetic hashed owner itself.
            let in_authority = index >= answers && index < answers + authority;
            if in_authority && kind == 50 {
                auth_nsec3_owners.insert(owner.clone());
                if let Some(zone_apex) = owner.parent()
                    && !zone_apex.is_root()
                {
                    any_in_owners.insert(zone_apex);
                }
            } else if in_authority && kind == 46 && rrsig_type_covered == Some(50) {
                auth_rrsig_nsec3_owners.push(owner.clone());
            } else {
                any_in_owners.insert(owner.clone());
            }
        }
        if index >= answers {
            continue;
        }
        if class != 1 {
            continue;
        }
        let data = match kind {
            1 => Data::Address(Ipv4Addr::from(
                <[u8; 4]>::try_from(data).map_err(|_| invalid("invalid A RDLENGTH"))?,
            )),
            5 => {
                let target = cname_target.ok_or(invalid("invalid CNAME RDATA"))?;
                if target.to_hostname().is_none() {
                    return Err(invalid("invalid CNAME RDATA"));
                }
                Data::Alias(target)
            }
            24 | 25 | 30 | 46 | 47 | 50 => Data::Dnssec,
            _ => Data::Other,
        };
        records.push(Record { owner, ttl, data });
    }
    if r.pos != bytes.len() {
        return Err(invalid("unexpected trailing DNS data"));
    }
    // L15-1, L16-1, L18-3 & L19-6: Run ALL cross-record consistency checks (CNAME coexistence,
    // DNAME subdomain exclusion, and DNAME→CNAME substitution) BEFORE surfacing plain SERVFAIL so
    // malformed SERVFAIL responses return InvalidData.
    if cname_owners
        .keys()
        .any(|key| non_dnssec_non_cname_owners.contains(key))
    {
        return Err(invalid("CNAME coexists with other records"));
    }
    // M19-1 & M20-1: RFC 6672 §2.4 forbids descendant data records (including legacy KEY=25)
    // strictly below a DNAME owner in the same class, and RFC 6672 §§2.2/5.3.4.3 requires any
    // CNAME strictly below a DNAME owner to match `prefix + dname_target`.
    for (o_class, o_name) in &dname_excluded_owners {
        for ((d_class, d_owner), (d_target, _)) in &dname_owners {
            if o_class == d_class && o_name.apply_dname(d_owner, d_target).is_some() {
                return Err(invalid("record exists below DNAME owner"));
            }
        }
    }
    for ((c_class, c_owner), c_target) in &cname_owners {
        for ((d_class, d_owner), (d_target, _)) in &dname_owners {
            if c_class == d_class
                && let Some(expected) = c_owner.apply_dname(d_owner, d_target)
                && expected.as_ref() != Some(c_target)
            {
                return Err(invalid("CNAME contradicts DNAME substitution"));
            }
        }
    }
    // L18-6 & L19-6: Now that OPT extended RCODEs and cross-record invariants have passed, surface
    // plain SERVFAIL.
    if flags & 15 == 2 {
        return Err(io::Error::new(ErrorKind::WouldBlock, "DNS SERVFAIL"));
    }
    // M11-2: Only exempt Authority RRSIG(type_covered=50) owners that match a validated Authority
    // NSEC3 proof record in the same message; orphan RRSIG(NSEC3) records still count as existing.
    for rrsig_owner in auth_rrsig_nsec3_owners {
        if auth_nsec3_owners.contains(&rrsig_owner) {
            if let Some(zone_apex) = rrsig_owner.parent()
                && !zone_apex.is_root()
            {
                any_in_owners.insert(zone_apex);
            }
        } else {
            any_in_owners.insert(rrsig_owner);
        }
    }
    let mut owner = &qname;
    let mut seen: BTreeSet<&WireName> = BTreeSet::new();
    let mut ttl = u32::MAX;
    loop {
        if !seen.insert(owner) || seen.len() > 17 {
            return Err(invalid("CNAME loop or depth limit"));
        }
        let mut target: Option<&WireName> = None;
        let mut ips = Vec::new();
        // Records of other types (for example AAAA) never affect the A answer or its TTL.
        let mut other = false;
        for record in records.iter().filter(|rr| &rr.owner == owner) {
            match &record.data {
                Data::Dnssec => {}
                Data::Other => other = true,
                Data::Address(ip) => {
                    ttl = ttl.min(record.ttl);
                    if !public_address(*ip) {
                        return Err(io::Error::new(
                            ErrorKind::PermissionDenied,
                            "non-public or blocked DNS address",
                        ));
                    }
                    if !ips.contains(ip) {
                        ips.push(*ip);
                    }
                }
                Data::Alias(alias) => {
                    ttl = ttl.min(record.ttl);
                    if target
                        .replace(alias)
                        .is_some_and(|previous| previous != alias)
                    {
                        return Err(invalid("conflicting CNAME records"));
                    }
                }
            }
        }
        // M7-1 & M7-2: Under RFC 8020 §3.1, any existing class-IN record at OR strictly below
        // `owner` (including Answer DNSSEC NSEC/RRSIG or any descendant name) proves `owner`
        // exists at minimum as an empty non-terminal and contradicts NXDOMAIN.
        let nxdomain_conflict = flags & 15 == 3
            && any_in_owners
                .iter()
                .any(|candidate| candidate.is_same_or_descendant_of(owner));
        match target {
            // CDX-R1-13, R3-4, L15-1, L16-1 & M19-2: RFC 2181 §10.1 forbids CNAME coexisting with
            // non-DNSSEC data at every hop, and RFC 6672 §3.1 bounds any DNAME-synthesized CNAME
            // hop by the originating DNAME RR's TTL.
            Some(next) if ips.is_empty() && !other => {
                for ((d_class, d_owner), (d_target, d_ttl)) in &dname_owners {
                    if *d_class == 1 && owner.apply_dname(d_owner, d_target).is_some() {
                        ttl = ttl.min(*d_ttl);
                    }
                }
                owner = next;
            }
            Some(_) => return Err(invalid("CNAME coexists with other records")),
            // M19-1 (Codex + Claude): RFC 6672 §§2.4 & 3.2 — if an IN DNAME strictly covers
            // `owner` with no synthesized CNAME, neither direct data nor NXDOMAIN/NODATA for
            // `owner` is valid.
            None if dname_owners
                .iter()
                .any(|((d_class, d_owner), (d_target, _))| {
                    *d_class == 1 && owner.apply_dname(d_owner, d_target).is_some()
                }) =>
            {
                return Err(invalid("missing synthesized CNAME for DNAME"));
            }
            // L-18, R3-4, R4-9, R5-7, M-1, M7-1 & M7-2: A provider cannot deny a name with NXDOMAIN
            // while carrying any class-IN record at or below that denied terminal name.
            None if flags & 15 == 3 && (other || !ips.is_empty() || nxdomain_conflict) => {
                return Err(invalid("NXDOMAIN with matching records"));
            }
            None if ips.is_empty() => {
                // Only a complete, structurally valid NXDOMAIN can invalidate LKG.
                // L16-3 & L17-1: RFC 2308 §§2.1–2.2 distinguishes NOERROR with Authority NS and no
                // SOA (either empty Answer or following a CNAME) as a referral.
                let neg = if flags & 15 == 3 {
                    Negative::NxDomain
                } else if authority_ns && !authority_soa {
                    Negative::Referral
                } else if seen.len() > 1 && !authority_soa {
                    Negative::IncompleteAlias
                } else {
                    Negative::NoData
                };
                return Err(io::Error::new(ErrorKind::NotFound, neg));
            }
            None => return Ok(Answer { ips, ttl }),
        }
    }
}

#[cfg(test)]
mod tests;
