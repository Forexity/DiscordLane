use super::*;
const NAME: &str = "example.org";
const ID: u16 = 0x8a55;
const QUESTION: [u8; 2] = [0xc0, 12];

fn reply(answers: u16) -> Vec<u8> {
    let mut p = query(NAME, ID).unwrap();
    p[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
    p[6..8].copy_from_slice(&answers.to_be_bytes());
    p
}
fn rr_class(p: &mut Vec<u8>, owner: &[u8], kind: u16, class: u16, ttl: u32, data: &[u8]) -> usize {
    p.extend_from_slice(owner);
    p.extend_from_slice(&kind.to_be_bytes());
    p.extend_from_slice(&class.to_be_bytes());
    p.extend_from_slice(&ttl.to_be_bytes());
    p.extend_from_slice(&(data.len() as u16).to_be_bytes());
    let start = p.len();
    p.extend_from_slice(data);
    start
}
fn rr(p: &mut Vec<u8>, owner: &[u8], kind: u16, ttl: u32, data: &[u8]) -> usize {
    rr_class(p, owner, kind, 1, ttl, data)
}
fn good() -> Vec<u8> {
    let mut p = reply(1);
    rr(&mut p, &QUESTION, 1, 60, &[1, 1, 1, 1]);
    p
}
fn pointer(at: usize) -> [u8; 2] {
    (0xc000 | at as u16).to_be_bytes()
}
#[test]
fn query_matches_rfc1035_wire_shape() {
    assert_eq!(
        query("EXAMPLE.org", ID).unwrap(),
        b"\x8a\x55\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03org\x00\x00\x01\x00\x01"
    );
}
#[test]
fn multiple_addresses_deduplicate_and_take_lowest_ttl() {
    let mut p = reply(3);
    for (ttl, ip) in [(600, [1, 1, 1, 1]), (30, [8, 8, 4, 4]), (60, [1, 1, 1, 1])] {
        rr(&mut p, &QUESTION, 1, ttl, &ip);
    }
    let a = parse(&p, NAME, ID).unwrap();
    assert_eq!(
        a.ips,
        vec![Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(8, 8, 4, 4)]
    );
    assert_eq!(a.ttl, 30);
}
#[test]
fn compressed_cname_chain_limits_ttl() {
    let mut p = reply(3);
    let alias = rr(&mut p, &QUESTION, 5, 20, b"\x03cdn\xc0\x0c");
    let mut next = b"\x04edge".to_vec();
    next.extend_from_slice(&pointer(alias));
    let canonical = rr(&mut p, &pointer(alias), 5, 10, &next);
    rr(&mut p, &pointer(canonical), 1, 60, &[8, 8, 8, 8]);
    assert_eq!(parse(&p, NAME, ID).unwrap().ttl, 10);
}
#[test]
fn unrelated_and_additional_a_cannot_satisfy_question() {
    let mut p = reply(1);
    rr(&mut p, b"\x03bad\xc0\x0c", 1, 60, &[8, 8, 8, 8]);
    p[10..12].copy_from_slice(&1u16.to_be_bytes());
    rr(&mut p, &QUESTION, 1, 60, &[1, 1, 1, 1]);
    assert_eq!(parse(&p, NAME, ID).unwrap_err().kind(), ErrorKind::NotFound);
}
#[test]
fn mismatched_ids_questions_types_and_classes_fail() {
    let p = good();
    assert!(parse(&p, NAME, ID + 1).is_err());
    assert!(parse(&p, "example.net", ID).is_err());
    let end = query(NAME, ID).unwrap().len();
    for index in [5, end - 3, end - 1] {
        let mut p = p.clone();
        p[index] = 2;
        assert!(parse(&p, NAME, ID).is_err());
    }
}
#[test]
fn qr_tc_opcode_and_rcode_checked() {
    for flags in [0x0100u16, 0x8380, 0x8980, 0x81c0, 0x8182, 0x8183, 0x8185] {
        let mut p = good();
        p[2..4].copy_from_slice(&flags.to_be_bytes());
        assert!(parse(&p, NAME, ID).is_err());
    }
}
#[test]
fn self_reference_and_excessive_pointer_hops_rejected() {
    let mut p = reply(1);
    let at = p.len();
    rr(&mut p, &pointer(at), 1, 60, &[1, 1, 1, 1]);
    assert!(parse(&p, NAME, ID).is_err());
    let mut p = vec![0; 13];
    let mut offsets = BTreeSet::from([12usize]);
    let mut at = 12;
    for _ in 0..16 {
        let next = p.len();
        p.extend_from_slice(&pointer(at));
        offsets.insert(next);
        at = next;
    }
    assert!(
        Reader { bytes: &p, pos: at }
            .wire_name(&mut offsets.clone())
            .unwrap()
            .is_root()
    );
    let next = p.len();
    p.extend_from_slice(&pointer(at));
    offsets.insert(next);
    assert!(
        Reader {
            bytes: &p,
            pos: next
        }
        .wire_name(&mut offsets)
        .is_err()
    );

    // M10-5: RFC 1035 §4.1.4 — compression pointers targeting non-name RDATA (e.g. an A IPv4
    // address whose bytes look like a length-prefixed label + root) must be rejected.
    let mut bad_ptr = reply(0);
    bad_ptr[3] = 0x83;
    bad_ptr[11] = 2; // ARCOUNT=2
    let rdata_at = rr(&mut bad_ptr, b"\x03org\0", 1, 60, &[1, 0, 0, 1]);
    rr(&mut bad_ptr, &pointer(rdata_at), 1, 60, &[1, 1, 1, 1]);
    let err = parse(&bad_ptr, NAME, ID).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidData);
    assert!(!is_nxdomain(&err));

    // M11-4: RFC 1035 §§3.3.9 & 4.1.4 — compression pointers into compressible MX RDATA exchange
    // names are valid, while malformed pointers inside MX RDATA must be rejected.
    let mut good_mx = good();
    good_mx[11] = 2; // ARCOUNT=2
    let mx_at = rr(&mut good_mx, &QUESTION, 15, 60, b"\x00\x0a\x02mx\xc0\x0c");
    rr(&mut good_mx, &pointer(mx_at + 2), 1, 60, &[8, 8, 8, 8]);
    assert_eq!(
        parse(&good_mx, NAME, ID).unwrap().ips,
        vec![Ipv4Addr::new(1, 1, 1, 1)]
    );

    let mut bad_mx = reply(0);
    bad_mx[3] = 0x83;
    bad_mx[11] = 2;
    let a_rdata = rr(&mut bad_mx, b"\x03org\0", 1, 60, &[1, 0, 0, 1]);
    let mut bad_mx_rdata = vec![0x00, 0x0a];
    bad_mx_rdata.extend_from_slice(&pointer(a_rdata));
    rr(&mut bad_mx, b"\x03org\0", 15, 60, &bad_mx_rdata);
    let err = parse(&bad_mx, NAME, ID).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidData);
    assert!(!is_nxdomain(&err));

    // M12-5: RFC 3597 §4 compressible NAPTR (35), SIG (24), and NXT (30) RDATA names also supply
    // valid compression pointer targets.
    let mut good_naptr = good();
    good_naptr[11] = 2;
    let naptr_at = rr(
        &mut good_naptr,
        &QUESTION,
        35,
        60,
        b"\x00\x01\x00\x01\x00\x00\x00\x02mx\x07example\x03org\0",
    );
    rr(
        &mut good_naptr,
        &pointer(naptr_at + 7),
        1,
        60,
        &[8, 8, 8, 8],
    );
    assert_eq!(
        parse(&good_naptr, NAME, ID).unwrap().ips,
        vec![Ipv4Addr::new(1, 1, 1, 1)]
    );

    // CL-L1: RFC 1035 §4.1.4 permits compression pointers targeting earlier uncompressed domain
    // names inside DNAME (39), RRSIG (46) Signer's Name, and NSEC (47) Next Domain Name.
    let dname_q = "www.example.org";
    let mut good_dname = query(dname_q, ID).unwrap();
    good_dname[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
    good_dname[6..8].copy_from_slice(&3u16.to_be_bytes());
    let dname_at = rr(
        &mut good_dname,
        &pointer(16),
        39,
        60,
        b"\x07example\x03net\0",
    );
    let mut cname_via_dname = b"\x03www".to_vec();
    cname_via_dname.extend_from_slice(&pointer(dname_at));
    let cname_at = rr(&mut good_dname, &pointer(12), 5, 60, &cname_via_dname);
    rr(&mut good_dname, &pointer(cname_at), 1, 60, &[1, 2, 3, 4]);
    assert_eq!(
        parse(&good_dname, dname_q, ID).unwrap().ips,
        vec![Ipv4Addr::new(1, 2, 3, 4)]
    );

    // M17-3: Conflicting DNAME targets at the same owner violate RFC 6672 §2.4 singleton rule.
    let mut bad_dname = query(dname_q, ID).unwrap();
    bad_dname[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
    bad_dname[6..8].copy_from_slice(&4u16.to_be_bytes());
    let d1 = rr(
        &mut bad_dname,
        &pointer(16),
        39,
        60,
        b"\x07example\x03net\0",
    );
    rr(
        &mut bad_dname,
        &pointer(16),
        39,
        60,
        b"\x07example\x03com\0",
    );
    let mut c_target = b"\x03www".to_vec();
    c_target.extend_from_slice(&pointer(d1));
    let c1 = rr(&mut bad_dname, &pointer(12), 5, 60, &c_target);
    rr(&mut bad_dname, &pointer(c1), 1, 60, &[1, 2, 3, 4]);
    assert_eq!(
        parse(&bad_dname, dname_q, ID).unwrap_err().kind(),
        ErrorKind::InvalidData
    );

    // M18-1: Synthesized CNAME contradicting DNAME suffix substitution (RFC 6672 §§2.2, 5.3.4.3).
    let mut bad_dname_sub = query(dname_q, ID).unwrap();
    bad_dname_sub[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
    bad_dname_sub[6..8].copy_from_slice(&3u16.to_be_bytes());
    let d_sub = rr(
        &mut bad_dname_sub,
        &pointer(16),
        39,
        60,
        b"\x07example\x03net\0",
    );
    let mut wrong_c = b"\x03ftp".to_vec();
    wrong_c.extend_from_slice(&pointer(d_sub));
    let c_sub = rr(&mut bad_dname_sub, &pointer(12), 5, 60, &wrong_c);
    rr(&mut bad_dname_sub, &pointer(c_sub), 1, 60, &[1, 2, 3, 4]);
    assert_eq!(
        parse(&bad_dname_sub, dname_q, ID).unwrap_err().kind(),
        ErrorKind::InvalidData
    );

    // L18-3: Non-IN (class 3) CNAME + DNAME coexistence at the same owner must fail (RFC 6672 §2.4).
    let mut non_in_cname_dname = good();
    non_in_cname_dname[11] = 2;
    rr_class(
        &mut non_in_cname_dname,
        b"\x05alias\x07example\x03org\0",
        5,
        3,
        60,
        b"\x03cdn\x07example\x03net\0",
    );
    rr_class(
        &mut non_in_cname_dname,
        b"\x05alias\x07example\x03org\0",
        39,
        3,
        60,
        b"\x07example\x03net\0",
    );
    assert_eq!(
        parse(&non_in_cname_dname, NAME, ID).unwrap_err().kind(),
        ErrorKind::InvalidData
    );

    // M19-2: RFC 6672 §3.1 — returned Answer TTL cannot exceed the originating DNAME TTL.
    let mut low_ttl_dname = query(dname_q, ID).unwrap();
    low_ttl_dname[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
    low_ttl_dname[6..8].copy_from_slice(&3u16.to_be_bytes());
    let d_low = rr(
        &mut low_ttl_dname,
        &pointer(16),
        39,
        1,
        b"\x07example\x03net\0",
    );
    let mut c_low_t = b"\x03www".to_vec();
    c_low_t.extend_from_slice(&pointer(d_low));
    let c_low = rr(&mut low_ttl_dname, &pointer(12), 5, 60, &c_low_t);
    rr(&mut low_ttl_dname, &pointer(c_low), 1, 60, &[1, 2, 3, 4]);
    let ans = parse(&low_ttl_dname, dname_q, ID).unwrap();
    assert_eq!((ans.ips, ans.ttl), (vec![Ipv4Addr::new(1, 2, 3, 4)], 1));

    // M20-1: Legacy KEY (type 25) strictly below a DNAME owner violates RFC 6672 §2.4.
    let mut dname_with_sub_key = low_ttl_dname.clone();
    dname_with_sub_key[11] = 1;
    rr(
        &mut dname_with_sub_key,
        b"\x03bad\xc0\x10",
        25,
        60,
        &[0xc0, 0x00, 0x03, 0x03],
    );
    assert_eq!(
        parse(&dname_with_sub_key, dname_q, ID).unwrap_err().kind(),
        ErrorKind::InvalidData
    );

    // M19-1 (Codex + Claude): A direct A record or NXDOMAIN strictly below an IN DNAME owner
    // without a synthesized CNAME must fail as InvalidData (never returning A or NxDomain).
    let mut dname_direct_a = query(dname_q, ID).unwrap();
    dname_direct_a[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
    dname_direct_a[6..8].copy_from_slice(&2u16.to_be_bytes());
    rr(
        &mut dname_direct_a,
        &pointer(16),
        39,
        60,
        b"\x07example\x03net\0",
    );
    rr(&mut dname_direct_a, &pointer(12), 1, 60, &[1, 2, 3, 4]);
    assert_eq!(
        parse(&dname_direct_a, dname_q, ID).unwrap_err().kind(),
        ErrorKind::InvalidData
    );

    let mut dname_nxdomain_no_cname = query(dname_q, ID).unwrap();
    dname_nxdomain_no_cname[2..4].copy_from_slice(&0x8183u16.to_be_bytes());
    dname_nxdomain_no_cname[6..8].copy_from_slice(&1u16.to_be_bytes());
    rr(
        &mut dname_nxdomain_no_cname,
        &pointer(16),
        39,
        60,
        b"\x07example\x03net\0",
    );
    let err = parse(&dname_nxdomain_no_cname, dname_q, ID).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidData);
    assert!(!is_nxdomain(&err));

    // L19-6: Malformed SERVFAIL carrying contradictory DNAME->CNAME substitution or CNAME+DNAME
    // coexistence must return InvalidData rather than WouldBlock("DNS SERVFAIL").
    let mut bad_dname_servfail = bad_dname_sub.clone();
    bad_dname_servfail[3] = 0x82;
    assert_eq!(
        parse(&bad_dname_servfail, dname_q, ID).unwrap_err().kind(),
        ErrorKind::InvalidData
    );
    let mut non_in_servfail = non_in_cname_dname.clone();
    non_in_servfail[3] = 0x82;
    assert_eq!(
        parse(&non_in_servfail, NAME, ID).unwrap_err().kind(),
        ErrorKind::InvalidData
    );

    // L19-5: Compression pointers targeting RFC 9460 HTTPS (65) / SVCB (64) uncompressed
    // TargetName are permitted per RFC 1035 §4.1.4.
    let mut good_https_ptr = good();
    good_https_ptr[11] = 2;
    let https_at = rr(
        &mut good_https_ptr,
        &QUESTION,
        65,
        60,
        b"\x00\x01\x03svc\x07example\x03org\0",
    );
    rr(
        &mut good_https_ptr,
        &pointer(https_at + 2),
        1,
        60,
        &[8, 8, 8, 8],
    );
    assert_eq!(
        parse(&good_https_ptr, NAME, ID).unwrap().ips,
        vec![Ipv4Addr::new(1, 1, 1, 1)]
    );

    // L19-3 & L20-3: RFC 8078 §4 / RFC 7344 — CDS/CDNSKEY deletion records cannot coexist with
    // ordinary CDS or CDNSKEY records at the same (class, owner).
    let mut mixed_cds = good();
    mixed_cds[11] = 2;
    rr(&mut mixed_cds, &QUESTION, 59, 60, &[0, 0, 0, 0, 0]);
    let mut ordinary_cds = vec![0x12, 0x34, 13, 2];
    ordinary_cds.extend_from_slice(&[0xaa; 32]);
    rr(&mut mixed_cds, &QUESTION, 59, 60, &ordinary_cds);
    assert_eq!(
        parse(&mixed_cds, NAME, ID).unwrap_err().kind(),
        ErrorKind::InvalidData
    );

    let mut mixed_cds_cdnskey = good();
    mixed_cds_cdnskey[11] = 2;
    rr(&mut mixed_cds_cdnskey, &QUESTION, 59, 60, &[0, 0, 0, 0, 0]);
    let mut ordinary_cdnskey = vec![0x01, 0x01, 3, 15];
    ordinary_cdnskey.extend_from_slice(&[0x11; 32]);
    rr(&mut mixed_cds_cdnskey, &QUESTION, 60, 60, &ordinary_cdnskey);
    assert_eq!(
        parse(&mixed_cds_cdnskey, NAME, ID).unwrap_err().kind(),
        ErrorKind::InvalidData
    );

    // L17-3 & L18-2: Compression pointers targeting PRIVATEDNS (alg 253) domain-name prefixes in
    // DNSKEY (48), CDNSKEY (60), and RRSIG (46) payloads are permitted.
    for key_rrtype in [48u16, 60u16] {
        let mut good_privdns_key_ptr = good();
        good_privdns_key_ptr[11] = 2;
        let key_start = rr(
            &mut good_privdns_key_ptr,
            &QUESTION,
            key_rrtype,
            60,
            b"\x01\x00\x03\xfd\x03alg\x07example\x03net\0\xaa",
        );
        rr(
            &mut good_privdns_key_ptr,
            &pointer(key_start + 4),
            1,
            60,
            &[8, 8, 8, 8],
        );
        assert_eq!(
            parse(&good_privdns_key_ptr, NAME, ID).unwrap().ips,
            vec![Ipv4Addr::new(1, 1, 1, 1)],
            "key_rrtype={key_rrtype}"
        );
    }

    let mut good_privdns_sig_ptr = good();
    good_privdns_sig_ptr[11] = 2;
    let mut priv_rrsig = vec![0u8; 18];
    priv_rrsig[1] = 1; // A
    priv_rrsig[2] = 253; // PRIVATEDNS
    priv_rrsig[3] = 2; // example.org
    priv_rrsig.extend_from_slice(b"\x03org\0"); // signer (5 bytes)
    priv_rrsig.extend_from_slice(b"\x03alg\x07example\x03net\0\xaa"); // prefix at +23
    let sig_start = rr(&mut good_privdns_sig_ptr, &QUESTION, 46, 60, &priv_rrsig);
    rr(
        &mut good_privdns_sig_ptr,
        &pointer(sig_start + 23),
        1,
        60,
        &[8, 8, 8, 8],
    );
    assert_eq!(
        parse(&good_privdns_sig_ptr, NAME, ID).unwrap().ips,
        vec![Ipv4Addr::new(1, 1, 1, 1)]
    );

    let mut good_nsec_ptr = good();
    good_nsec_ptr[11] = 2;
    let nsec_at = rr(
        &mut good_nsec_ptr,
        &QUESTION,
        47,
        60,
        b"\x04next\x07example\x03org\0\x00\x06\x40\x00\x00\x00\x00\x03",
    );
    rr(&mut good_nsec_ptr, &pointer(nsec_at), 1, 60, &[8, 8, 8, 8]);
    assert_eq!(
        parse(&good_nsec_ptr, NAME, ID).unwrap().ips,
        vec![Ipv4Addr::new(1, 1, 1, 1)]
    );

    // M13-3: RFC 2535 §5.2 compliant NXT bitmap (4 octets carrying A + bit 30 NXT = 0x02).
    let mut good_nxt = good();
    good_nxt[11] = 2;
    let nxt_at = rr(
        &mut good_nxt,
        &QUESTION,
        30,
        60,
        b"\x04next\xc0\x0c\x40\x00\x00\x02",
    );
    rr(&mut good_nxt, &pointer(nxt_at), 1, 60, &[8, 8, 8, 8]);
    assert_eq!(
        parse(&good_nxt, NAME, ID).unwrap().ips,
        vec![Ipv4Addr::new(1, 1, 1, 1)]
    );
}
#[test]
fn truncated_packets_and_incorrect_rdlength_fail() {
    let p = good();
    for i in 0..p.len() {
        assert!(parse(&p[..i], NAME, ID).is_err(), "prefix {i}");
    }
    let mut p = reply(1);
    rr(&mut p, &QUESTION, 1, 10, &[1, 1, 1]);
    assert!(parse(&p, NAME, ID).is_err());
    let mut p = reply(1);
    rr(&mut p, &QUESTION, 5, 10, b"\x03cdn\xc0\x0c\x00");
    assert!(parse(&p, NAME, ID).is_err());
}
#[test]
fn cname_cycles_conflicts_and_mixed_data_rejected() {
    let mut p = reply(1);
    rr(&mut p, &QUESTION, 5, 60, &QUESTION);
    assert!(parse(&p, NAME, ID).is_err());
    for (kind, data) in [(1, &[1, 1, 1, 1][..]), (5, &b"\x01z\xc0\x0c"[..])] {
        let mut p = reply(2);
        rr(&mut p, &QUESTION, 5, 60, b"\x01a\xc0\x0c");
        rr(&mut p, &QUESTION, kind, 60, data);
        assert!(parse(&p, NAME, ID).is_err());
    }
}
#[test]
fn reject_special_addresses_and_isp_sinkhole() {
    for s in [
        "0.5.1.1",
        "10.0.0.1",
        "100.64.0.1",
        "100.127.255.255",
        "127.77.0.1",
        "169.254.0.1",
        "172.16.1.1",
        "172.31.255.255",
        "192.168.0.1",
        "192.0.2.1",
        "192.0.0.1",
        "198.18.0.1",
        "198.51.100.3",
        "203.0.113.4",
        "224.0.0.1",
        "240.0.0.1",
        "255.255.255.255",
        "195.175.254.2",
    ] {
        let ip: Ipv4Addr = s.parse().unwrap();
        let mut p = reply(2);
        rr(&mut p, &QUESTION, 1, 60, &[1, 1, 1, 1]);
        rr(&mut p, &QUESTION, 1, 60, &ip.octets());
        assert_eq!(
            parse(&p, NAME, ID).unwrap_err().kind(),
            ErrorKind::PermissionDenied,
            "{s}"
        );
    }
    for s in [
        "100.63.255.255",
        "100.128.0.0",
        "172.15.255.255",
        "172.32.0.0",
        "1.0.0.1",
    ] {
        assert!(public_address(s.parse().unwrap()), "{s}");
    }
}
#[test]
fn wire_size_trailing_bytes_and_extended_rcode_checked() {
    let mut p = good();
    p.push(0);
    assert!(parse(&p, NAME, ID).is_err());
    assert!(parse(&vec![0; 65536], NAME, ID).is_err());
    let mut p = good();
    p[11] = 1;
    rr(&mut p, &[0], 41, 1 << 24, &[]);
    assert!(parse(&p, NAME, ID).is_err());

    // L18-6: RCODE=2 (SERVFAIL) combined with a nonzero OPT extended RCODE (full RCODE=18) must
    // fail as InvalidData rather than WouldBlock("DNS SERVFAIL") per RFC 6891 §6.1.3.
    let mut ext_rcode18 = reply(0);
    ext_rcode18[3] = 0x82;
    ext_rcode18[11] = 1;
    rr(&mut ext_rcode18, &[0], 41, 1 << 24, &[]);
    assert_eq!(
        parse(&ext_rcode18, NAME, ID).unwrap_err().kind(),
        ErrorKind::InvalidData
    );
}
#[test]
fn ttl_high_bit_cannot_create_long_lived_entry() {
    let mut p = reply(1);
    rr(&mut p, &QUESTION, 1, 0xffff_ffff, &[1, 1, 1, 1]);
    assert_eq!(parse(&p, NAME, ID).unwrap().ttl, 0);
}

#[test]
fn negative_answers_are_typed_and_fully_parsed() {
    let mut p = reply(0);
    let kind = |buf: &[u8]| {
        parse(buf, NAME, ID)
            .unwrap_err()
            .into_inner()
            .unwrap()
            .downcast::<Negative>()
            .unwrap()
    };
    assert_eq!(*kind(&p), Negative::NoData);
    p[3] = 0x83;
    assert_eq!(*kind(&p), Negative::NxDomain);
    p[9] = 1;
    assert!(!is_nxdomain(&parse(&p, NAME, ID).unwrap_err()));
    let mut q = reply(1);
    rr(&mut q, &QUESTION, 5, 10, b"\x03cdn\xc0\x0c");
    assert_eq!(*kind(&q), Negative::IncompleteAlias);
    // L16-3 & L17-1: RFC 2308 §§2.1–2.2 — NOERROR with Authority NS and no SOA (both empty
    // Answer and following an Answer CNAME) is a referral, not NODATA or IncompleteAlias.
    let mut referral = reply(0);
    referral[9] = 1; // NSCOUNT=1
    rr(&mut referral, b"\x03org\0", 2, 60, b"\x03ns1\x03net\0");
    assert_eq!(*kind(&referral), Negative::Referral);

    let mut cname_referral = reply(1);
    cname_referral[9] = 1; // NSCOUNT=1
    rr(
        &mut cname_referral,
        &QUESTION,
        5,
        60,
        b"\x03cdn\x07example\x03net\0",
    );
    rr(
        &mut cname_referral,
        b"\x07example\x03net\0",
        2,
        60,
        b"\x03ns1\x03net\0",
    );
    assert_eq!(*kind(&cname_referral), Negative::Referral);
    let mut bad = good();
    bad[3] = 0x83;
    assert!(parse(&bad, NAME, ID).is_err());
}

#[test]
fn nxdomain_with_matching_aaaa_is_invalid_and_never_invalidates_cache() {
    let aaaa = [
        0x26, 0x06, 0x47, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x68, 0x10, 0x84, 0xe5,
    ];
    let mut p = reply(1);
    p[3] = 0x83;
    rr(&mut p, &QUESTION, 28, 60, &aaaa);
    let e = parse(&p, NAME, ID).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidData);
    assert_eq!(e.to_string(), "NXDOMAIN with matching records");
    assert!(!is_nxdomain(&e));
    // The same contradiction at the end of a CNAME chain.
    let mut p = reply(2);
    p[3] = 0x83;
    let alias = rr(&mut p, &QUESTION, 5, 60, b"\x03cdn\xc0\x0c");
    rr(&mut p, &pointer(alias), 28, 60, &aaaa);
    let e = parse(&p, NAME, ID).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidData);
    assert!(!is_nxdomain(&e));
    // CDX-R1-13: Contradictory AAAA on an intermediate CNAME owner (direct and multi-hop) must fail.
    let mut p = reply(2);
    p[3] = 0x83;
    rr(&mut p, &QUESTION, 5, 60, b"\x03cdn\xc0\x0c");
    rr(&mut p, &QUESTION, 28, 60, &aaaa);
    let e = parse(&p, NAME, ID).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidData);
    assert!(!is_nxdomain(&e));

    let mut p = reply(3);
    p[3] = 0x83;
    let hop1 = rr(&mut p, &QUESTION, 5, 60, b"\x03cdn\xc0\x0c");
    rr(&mut p, &pointer(hop1), 5, 60, b"\x04edge\xc0\x0c");
    rr(&mut p, &pointer(hop1), 28, 60, &aaaa);
    let e = parse(&p, NAME, ID).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidData);
    assert!(!is_nxdomain(&e));

    // Permitted DNSSEC metadata (RRSIG, type 46, ECDSA P-256) and L14-1 legacy SIG (type 24,
    // alg 1 RSAMD5) / NXT (type 30) / valid KEY (type 25) alongside CNAME remain valid
    // (RFC 2181 §10.1 & RFC 2535 §2.3.5).
    let mut rrsig_rdata = vec![0u8; 18];
    rrsig_rdata[1] = 5; // type_covered = CNAME
    rrsig_rdata[2] = 13; // algorithm = ECDSAP256SHA256
    rrsig_rdata[3] = 2; // labels = 2 ("example.org")
    rrsig_rdata.extend_from_slice(b"\x07example\x03org\0");
    rrsig_rdata.extend_from_slice(&[0xaa; 64]);
    let mut legacy_sig_rdata = rrsig_rdata.clone();
    legacy_sig_rdata[2] = 1; // legacy SIG algorithm = RSAMD5
    let legacy_nxt_rdata = b"\x04next\x07example\x03org\0\x04\x00\x00\x02"; // CNAME(5) + NXT(30)
    let mut valid_dsa_key = vec![0x00, 0x00, 0x03, 0x03, 0x00]; // flags=0, proto=3, alg=3 (DSA), T=0
    valid_dsa_key.extend_from_slice(&[0x11; 212]); // 20 (Q) + 3 * 64 (P, G, Y) = 212 bytes
    let nokey_rdata = [0xc0, 0x00, 0x03, 0x03]; // RFC 2535 §3.1.2 NOKEY
    for (dnssec_kind, dnssec_rdata) in [
        (46u16, rrsig_rdata.as_slice()),
        (24u16, legacy_sig_rdata.as_slice()),
        (30u16, &legacy_nxt_rdata[..]),
        (25u16, valid_dsa_key.as_slice()),
        (25u16, &nokey_rdata[..]),
    ] {
        let mut p = reply(3);
        let alias = rr(&mut p, &QUESTION, 5, 60, b"\x03cdn\xc0\x0c");
        rr(&mut p, &QUESTION, dnssec_kind, 60, dnssec_rdata);
        rr(&mut p, &pointer(alias), 1, 60, &[1, 1, 1, 1]);
        let a = parse(&p, NAME, ID).unwrap();
        assert_eq!(
            a.ips,
            vec![Ipv4Addr::new(1, 1, 1, 1)],
            "dnssec_kind={dnssec_kind}"
        );
    }

    // M15-5: Malformed/truncated KEY (e.g. DSA header `[0, 0, 3, 3]` with empty key material)
    // must NOT receive the CNAME metadata exemption.
    let mut bad_key_cname = reply(3);
    let alias = rr(&mut bad_key_cname, &QUESTION, 5, 60, b"\x03cdn\xc0\x0c");
    rr(&mut bad_key_cname, &QUESTION, 25, 60, &[0, 0, 3, 3]);
    rr(&mut bad_key_cname, &pointer(alias), 1, 60, &[1, 1, 1, 1]);
    assert_eq!(
        parse(&bad_key_cname, NAME, ID).unwrap_err().kind(),
        ErrorKind::InvalidData
    );

    // L15-1 & L16-1: NOERROR CNAME cross-section conflicts must fail symmetrically in BOTH
    // directions (Answer CNAME + Additional AAAA, and Answer A + Additional CNAME).
    let mut noerror_cname_conflict = reply(2);
    noerror_cname_conflict[11] = 1; // ARCOUNT=1
    let alias = rr(
        &mut noerror_cname_conflict,
        &QUESTION,
        5,
        60,
        b"\x03cdn\xc0\x0c",
    );
    rr(
        &mut noerror_cname_conflict,
        &pointer(alias),
        1,
        60,
        &[1, 1, 1, 1],
    );
    rr(&mut noerror_cname_conflict, &QUESTION, 28, 60, &aaaa);
    let e = parse(&noerror_cname_conflict, NAME, ID).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidData);
    assert_eq!(e.to_string(), "CNAME coexists with other records");

    let mut reverse_cname_conflict = good();
    reverse_cname_conflict[11] = 1; // ARCOUNT=1: Additional CNAME conflicting with Answer A
    rr(
        &mut reverse_cname_conflict,
        &QUESTION,
        5,
        60,
        b"\x03cdn\xc0\x0c",
    );
    let e = parse(&reverse_cname_conflict, NAME, ID).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidData);
    assert_eq!(e.to_string(), "CNAME coexists with other records");

    // R3-4: Contradictory IN AAAA or IN A for the denied owner in the Additional section must
    // also fail instead of invalidating LKG, while unrelated Additional records remain valid.
    for (kind, rdata) in [(28u16, &aaaa[..]), (1u16, &[1, 1, 1, 1][..])] {
        let mut p = reply(0);
        p[3] = 0x83;
        p[11] = 1; // ARCOUNT=1
        rr(&mut p, &QUESTION, kind, 60, rdata);
        let e = parse(&p, NAME, ID).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidData);
        assert_eq!(e.to_string(), "NXDOMAIN with matching records");
        assert!(!is_nxdomain(&e));
    }
    // L-8 & M7-2: Genuinely unrelated Additional owner ("other.net") does not contradict NXDOMAIN.
    let mut p = reply(0);
    p[3] = 0x83;
    p[11] = 1; // ARCOUNT=1 for an unrelated name
    rr(&mut p, b"\x05other\x03net\0", 28, 60, &aaaa);
    assert!(is_nxdomain(&parse(&p, NAME, ID).unwrap_err()));

    // R4-9: An Authority IN SOA whose owner matches the exact denied terminal name asserts the
    // name exists as a zone apex (RFC 8020 Appendix A) and contradicts NXDOMAIN, whereas a normal
    // parent-zone SOA remains a valid NXDOMAIN.
    let mut soa_rdata = Vec::new();
    soa_rdata.extend_from_slice(b"\x02ns\x07discord\x03com\0");
    soa_rdata.extend_from_slice(b"\x05admin\x07discord\x03com\0");
    soa_rdata.extend_from_slice(&[0u8; 20]);
    let mut exact_soa = reply(0);
    exact_soa[3] = 0x83;
    exact_soa[9] = 1; // NSCOUNT=1
    rr(&mut exact_soa, &QUESTION, 6, 60, &soa_rdata);
    let e = parse(&exact_soa, NAME, ID).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidData);
    assert_eq!(e.to_string(), "NXDOMAIN with matching records");
    assert!(!is_nxdomain(&e));

    // L-8: Question is "example.org", so parent-zone SOA/NS use "org" while "com" tests an
    // unrelated zone owner; both remain valid NXDOMAIN responses.
    let mut parent_soa = reply(0);
    parent_soa[3] = 0x83;
    parent_soa[9] = 1; // NSCOUNT=1 with parent zone "org"
    rr(&mut parent_soa, b"\x03org\0", 6, 60, &soa_rdata);
    assert!(is_nxdomain(&parse(&parent_soa, NAME, ID).unwrap_err()));

    let mut unrelated_soa = reply(0);
    unrelated_soa[3] = 0x83;
    unrelated_soa[9] = 1; // NSCOUNT=1 with unrelated zone "com"
    rr(&mut unrelated_soa, b"\x03com\0", 6, 60, &soa_rdata);
    assert!(is_nxdomain(&parse(&unrelated_soa, NAME, ID).unwrap_err()));

    // R5-7: An Authority IN NS whose owner matches the exact denied terminal name (directly or at
    // the end of a CNAME chain) establishes that the name exists and contradicts NXDOMAIN, while a
    // parent-zone Authority IN NS ("org") remains a valid NXDOMAIN.
    let ns_rdata = b"\x03ns1\x07example\x03org\0";
    let mut exact_ns = reply(0);
    exact_ns[3] = 0x83;
    exact_ns[9] = 1; // NSCOUNT=1
    rr(&mut exact_ns, &QUESTION, 2, 60, ns_rdata);
    let e = parse(&exact_ns, NAME, ID).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidData);
    assert_eq!(e.to_string(), "NXDOMAIN with matching records");
    assert!(!is_nxdomain(&e));

    let mut cname_terminal_ns = reply(1);
    cname_terminal_ns[3] = 0x83;
    cname_terminal_ns[9] = 1; // NSCOUNT=1 matching CNAME terminal "cdn.example.org"
    let alias = rr(&mut cname_terminal_ns, &QUESTION, 5, 60, b"\x03cdn\xc0\x0c");
    rr(&mut cname_terminal_ns, &pointer(alias), 2, 60, ns_rdata);
    let e = parse(&cname_terminal_ns, NAME, ID).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidData);
    assert_eq!(e.to_string(), "NXDOMAIN with matching records");
    assert!(!is_nxdomain(&e));

    let mut parent_ns = reply(0);
    parent_ns[3] = 0x83;
    parent_ns[9] = 1; // NSCOUNT=1 with parent zone "org"
    rr(&mut parent_ns, b"\x03org\0", 2, 60, ns_rdata);
    assert!(is_nxdomain(&parse(&parent_ns, NAME, ID).unwrap_err()));

    // M-1: Authority IN DS (type 43, SHA-256 32-byte digest) and Additional IN NS (type 2)
    // matching the exact denied terminal name (directly or at a CNAME terminal) contradict NXDOMAIN.
    let mut ds_rdata = vec![0x12, 0x34, 13, 2];
    ds_rdata.extend_from_slice(&[0xaa; 32]);
    for (section_off, kind, rdata) in [
        (9usize, 43u16, &ds_rdata[..]),
        (11usize, 2u16, &ns_rdata[..]),
    ] {
        let mut direct = reply(0);
        direct[3] = 0x83;
        direct[section_off] = 1;
        rr(&mut direct, &QUESTION, kind, 60, rdata);
        let e = parse(&direct, NAME, ID).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidData);
        assert_eq!(e.to_string(), "NXDOMAIN with matching records");
        assert!(!is_nxdomain(&e));

        let mut via_cname = reply(1);
        via_cname[3] = 0x83;
        via_cname[section_off] = 1;
        let hop = rr(&mut via_cname, &QUESTION, 5, 60, b"\x03cdn\xc0\x0c");
        rr(&mut via_cname, &pointer(hop), kind, 60, rdata);
        let e = parse(&via_cname, NAME, ID).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidData);
        assert_eq!(e.to_string(), "NXDOMAIN with matching records");
        assert!(!is_nxdomain(&e));
    }

    // M7-1 & M10-6: Answer-section IN NSEC (type 47, carrying mandatory RRSIG+NSEC bits plus A)
    // at the denied terminal owner (direct or via CNAME) proves the name exists (RFC 4034 §4) and
    // contradicts NXDOMAIN.
    let nsec_rdata = b"\x04next\x07example\x03org\0\x00\x06\x40\x00\x00\x00\x00\x03";
    let mut ans_nsec = reply(1);
    ans_nsec[3] = 0x83;
    rr(&mut ans_nsec, &QUESTION, 47, 60, nsec_rdata);
    let e = parse(&ans_nsec, NAME, ID).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidData);
    assert_eq!(e.to_string(), "NXDOMAIN with matching records");
    assert!(!is_nxdomain(&e));

    let mut cname_ans_nsec = reply(2);
    cname_ans_nsec[3] = 0x83;
    let hop = rr(&mut cname_ans_nsec, &QUESTION, 5, 60, b"\x03cdn\xc0\x0c");
    rr(&mut cname_ans_nsec, &pointer(hop), 47, 60, nsec_rdata);
    let e = parse(&cname_ans_nsec, NAME, ID).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidData);
    assert_eq!(e.to_string(), "NXDOMAIN with matching records");
    assert!(!is_nxdomain(&e));

    // M7-2: Descendant records ("bad.example.org") in Answer, Authority, or Additional prove
    // "example.org" exists as at least an empty non-terminal (RFC 8020 §3.1) and contradict NXDOMAIN.
    for section_off in [7usize, 9usize, 11usize] {
        let mut desc = reply(0);
        desc[3] = 0x83;
        desc[section_off] = 1;
        rr(&mut desc, b"\x03bad\xc0\x0c", 28, 60, &aaaa);
        let e = parse(&desc, NAME, ID).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidData);
        assert_eq!(e.to_string(), "NXDOMAIN with matching records");
        assert!(!is_nxdomain(&e));
    }

    // AAAA data for a genuinely unrelated owner ("other.net" or non-boundary "bad-example.org")
    // does not contradict the denial.
    for unrelated in [&b"\x05other\x03net\0"[..], b"\x0bbad-example\x03org\0"] {
        let mut p = reply(1);
        p[3] = 0x83;
        rr(&mut p, unrelated, 28, 60, &aaaa);
        assert!(is_nxdomain(&parse(&p, NAME, ID).unwrap_err()));
    }
    // Without NXDOMAIN an AAAA beside the A record changes neither addresses nor TTL.
    let mut p = reply(2);
    rr(&mut p, &QUESTION, 28, 5, &aaaa);
    rr(&mut p, &QUESTION, 1, 60, &[1, 1, 1, 1]);
    let a = parse(&p, NAME, ID).unwrap();
    assert_eq!((a.ips, a.ttl), (vec![Ipv4Addr::new(1, 1, 1, 1)], 60));
}

#[test]
fn malformed_authority_or_extended_rcode_never_invalidates_cache() {
    let mut p = reply(0);
    p[3] = 0x83;
    p[9] = 1;
    rr(&mut p, &QUESTION, 6, 60, &[]);
    assert!(!is_nxdomain(&parse(&p, NAME, ID).unwrap_err()));
    let mut p = reply(0);
    p[3] = 0x83;
    p[11] = 1;
    rr(&mut p, &[0], 41, 1 << 24, &[]);
    assert!(!is_nxdomain(&parse(&p, NAME, ID).unwrap_err()));
    let mut soa = vec![0, 0];
    soa.extend([0; 20]);
    let mut p = reply(1);
    p[9] = 1;
    rr(&mut p, &QUESTION, 5, 10, b"\x03cdn\xc0\x0c");
    rr(&mut p, b"\x03org\0", 6, 20, &soa);
    let e = parse(&p, NAME, ID).unwrap_err();
    assert_eq!(e.to_string(), "NODATA");

    // L8-2 & L9-2: Valid NXDOMAIN authority SOA carrying literal dots or `+` inside RFC 1035 §8 /
    // RFC 5322 mailbox RNAME labels (`first.last@example.org`, `ops+dns@example.org`) must still
    // be accepted as a valid NXDOMAIN.
    for rname in [
        &b"\x0afirst.last\x07example\x03org\0"[..],
        b"\x07ops+dns\x07example\x03org\0",
    ] {
        let mut mailbox_soa = Vec::new();
        mailbox_soa.extend_from_slice(b"\x03ns1\x07example\x03org\0");
        mailbox_soa.extend_from_slice(rname);
        mailbox_soa.extend_from_slice(&[0u8; 20]);
        let mut p = reply(0);
        p[3] = 0x83;
        p[9] = 1;
        rr(&mut p, b"\x03org\0", 6, 60, &mailbox_soa);
        assert!(is_nxdomain(&parse(&p, NAME, ID).unwrap_err()));
    }

    // M8-5, M9-3 & M9-4: Malformed Authority NSEC / NSEC3 / RRSIG / DS records (including wrong
    // digest/hash/signature lengths and impossible RRSIG Labels counts) must fail as InvalidData
    // and never produce a valid NXDOMAIN that invalidates cached LKG entries.
    let mut rrsig_short_p256 = vec![0u8; 18];
    rrsig_short_p256[1] = 6; // SOA
    rrsig_short_p256[2] = 13; // ECDSAP256SHA256 (requires 64-byte signature)
    rrsig_short_p256[3] = 1; // labels=1 for "org."
    rrsig_short_p256.extend_from_slice(b"\x03org\0\xaa");

    let mut rrsig_bad_labels = vec![0u8; 18];
    rrsig_bad_labels[1] = 6; // SOA
    rrsig_bad_labels[2] = 13; // ECDSAP256SHA256
    rrsig_bad_labels[3] = 2; // M9-4: impossible labels=2 for 1-label owner "org."
    rrsig_bad_labels.extend_from_slice(b"\x03org\0");
    rrsig_bad_labels.extend_from_slice(&[0xaa; 64]);

    let mut valid_rrsig_org = rrsig_bad_labels.clone();
    valid_rrsig_org[3] = 1; // valid labels=1 for "org."

    let mut rrsig_short_rsa512 = vec![0u8; 18];
    rrsig_short_rsa512[1] = 6;
    rrsig_short_rsa512[2] = 10; // RSASHA512 requires >= 128-byte signature (M10-3)
    rrsig_short_rsa512[3] = 1;
    rrsig_short_rsa512.extend_from_slice(b"\x03org\0");
    rrsig_short_rsa512.extend_from_slice(&[0xaa; 64]);

    let mut rrsig_short_sm2 = vec![0u8; 18];
    rrsig_short_sm2[1] = 6;
    rrsig_short_sm2[2] = 17; // SM2 requires 64-byte signature (M10-3)
    rrsig_short_sm2[3] = 1;
    rrsig_short_sm2.extend_from_slice(b"\x03org\0\xaa");

    let mut rrsig_short_gost12 = vec![0u8; 18];
    rrsig_short_gost12[1] = 6;
    rrsig_short_gost12[2] = 23; // GOST 2012 requires 64-byte signature (M10-3)
    rrsig_short_gost12[3] = 1;
    rrsig_short_gost12.extend_from_slice(b"\x03org\0\xaa");

    let mut rrsig_short_mldsa = vec![0u8; 18];
    rrsig_short_mldsa[1] = 6;
    rrsig_short_mldsa[2] = 18; // ML-DSA-44 requires 2420-byte signature (M11-1)
    rrsig_short_mldsa[3] = 1;
    rrsig_short_mldsa.extend_from_slice(b"\x03org\0\xaa");

    let mut rrsig_short_mtl = vec![0u8; 18];
    rrsig_short_mtl[1] = 6;
    rrsig_short_mtl[2] = 19; // MTL-ML-DSA-44 full type (0x01) requires condensed + full signed ladder (M12-3/M13-1)
    rrsig_short_mtl[3] = 1;
    rrsig_short_mtl.extend_from_slice(b"\x03org\0\x01\x00");

    // M13-1: 72-byte-short signed ladder (0 rungs, no ladder header) and nonzero reserved flags.
    let mut rrsig_trunc_mtl_ladder = vec![0u8; 18];
    rrsig_trunc_mtl_ladder[1] = 6;
    rrsig_trunc_mtl_ladder[2] = 19;
    rrsig_trunc_mtl_ladder[3] = 1;
    rrsig_trunc_mtl_ladder.extend_from_slice(b"\x03org\0");
    let mut short_mtl_sig = vec![0u8; 1 + 76 + 2420];
    short_mtl_sig[0] = 1;
    rrsig_trunc_mtl_ladder.extend_from_slice(&short_mtl_sig);

    let mut rrsig_nonzero_mtl_flags = vec![0u8; 18];
    rrsig_nonzero_mtl_flags[1] = 6;
    rrsig_nonzero_mtl_flags[2] = 19;
    rrsig_nonzero_mtl_flags[3] = 1;
    rrsig_nonzero_mtl_flags.extend_from_slice(b"\x03org\0");
    let mut bad_flag_mtl = vec![0u8; 1 + 76];
    bad_flag_mtl[0] = 2; // condensed
    bad_flag_mtl[1] = 1; // nonzero reserved flag
    rrsig_nonzero_mtl_flags.extend_from_slice(&bad_flag_mtl);

    // M15-1: Unnegotiated standalone condensed MTL signature (MTL-Type = 0x02, flags = 0x0000)
    // must be rejected because `query()` does not advertise SigTag.
    let mut rrsig_unnegotiated_condensed_mtl = vec![0u8; 18];
    rrsig_unnegotiated_condensed_mtl[1] = 6;
    rrsig_unnegotiated_condensed_mtl[2] = 19;
    rrsig_unnegotiated_condensed_mtl[3] = 1;
    rrsig_unnegotiated_condensed_mtl.extend_from_slice(b"\x03org\0");
    let mut condensed_mtl = vec![0u8; 1 + 76];
    condensed_mtl[0] = 2;
    rrsig_unnegotiated_condensed_mtl.extend_from_slice(&condensed_mtl);

    let mut rrsig_alg1_rsamd5 = vec![0u8; 18];
    rrsig_alg1_rsamd5[1] = 6;
    rrsig_alg1_rsamd5[2] = 1; // M12-1: RSA/MD5 is not a zone-signing algorithm
    rrsig_alg1_rsamd5[3] = 1;
    rrsig_alg1_rsamd5.extend_from_slice(b"\x03org\0");
    rrsig_alg1_rsamd5.extend_from_slice(&[0xaa; 64]);

    let mut rrsig_privdns_compressed = vec![0u8; 18];
    rrsig_privdns_compressed[1] = 6;
    rrsig_privdns_compressed[2] = 253; // M12-4: PRIVATEDNS forbids compressed prefix name
    rrsig_privdns_compressed[3] = 1;
    rrsig_privdns_compressed.extend_from_slice(b"\x03org\0\xc0\x0c");

    let mut rrsig_privoid_truncated = vec![0u8; 18];
    rrsig_privoid_truncated[1] = 6;
    rrsig_privoid_truncated[2] = 254; // M12-4: PRIVATEOID declares 4-byte OID with 1 byte supplied
    rrsig_privoid_truncated[3] = 1;
    rrsig_privoid_truncated.extend_from_slice(b"\x03org\0\x04\x2a");

    let mut rrsig_privoid_bad_ber = vec![0u8; 18];
    rrsig_privoid_bad_ber[1] = 6;
    rrsig_privoid_bad_ber[2] = 254; // M13-2: PRIVATEOID with invalid BER OID octet 0x80
    rrsig_privoid_bad_ber[3] = 1;
    rrsig_privoid_bad_ber.extend_from_slice(b"\x03org\0\x01\x80\xaa");

    // M13-5: RRSIG covering RRSIG (type_covered == 46) is prohibited by RFC 4035 §2.2.
    let mut rrsig_covers_rrsig = valid_rrsig_org.clone();
    rrsig_covers_rrsig[0..2].copy_from_slice(&46u16.to_be_bytes());

    // M14-1: Full MTL-ML-DSA-44 with mismatched condensed vs signed-ladder SID must fail, while
    // matching SID passes.
    let mut mtl_full_mismatched_sid = vec![0u8; 18];
    mtl_full_mismatched_sid[1] = 6;
    mtl_full_mismatched_sid[2] = 19;
    mtl_full_mismatched_sid[3] = 1;
    mtl_full_mismatched_sid.extend_from_slice(b"\x03org\0");
    let mut mtl_sig = vec![0u8; 2569];
    mtl_sig[0] = 1; // full
    mtl_sig[79] = 1; // ladder SID byte 0 differs from condensed SID (sig[3] == 0)
    mtl_sig[111..113].copy_from_slice(&1u16.to_be_bytes());
    mtl_sig[145..149].copy_from_slice(&2420u32.to_be_bytes());
    mtl_full_mismatched_sid.extend_from_slice(&mtl_sig);

    let mut mtl_full_valid = vec![0u8; 18];
    mtl_full_valid[1] = 6;
    mtl_full_valid[2] = 19;
    mtl_full_valid[3] = 1;
    mtl_full_valid.extend_from_slice(b"\x03org\0");
    let mut mtl_sig_ok = mtl_sig;
    mtl_sig_ok[3] = 1; // condensed SID now matches ladder SID
    mtl_full_valid.extend_from_slice(&mtl_sig_ok);

    // L18-5: Duplicate `[0, 0]` rungs in MTL signed ladder violate binary rung strategy (§1.3).
    let mut mtl_dup_rungs = vec![0u8; 18];
    mtl_dup_rungs[1] = 6;
    mtl_dup_rungs[2] = 19;
    mtl_dup_rungs[3] = 1;
    mtl_dup_rungs.extend_from_slice(b"\x03org\0");
    let mut mtl_sig_dup = mtl_sig_ok[..113].to_vec();
    mtl_sig_dup[111..113].copy_from_slice(&2u16.to_be_bytes()); // rung_count = 2
    mtl_sig_dup.extend_from_slice(&mtl_sig_ok[113..145]); // rung 0: [0, 0]
    mtl_sig_dup.extend_from_slice(&mtl_sig_ok[113..145]); // duplicate rung 1: [0, 0]
    mtl_sig_dup.extend_from_slice(&mtl_sig_ok[145..]); // sig_len + ML-DSA-44 sig
    mtl_dup_rungs.extend_from_slice(&mtl_sig_dup);

    // M14-4: DSA algorithms 3 and 6 permit only T in 0..=8 (RFC 2536 §§2–3, RFC 5155 §2).
    let mut rrsig_bad_dsa_t = vec![0u8; 18];
    rrsig_bad_dsa_t[1] = 6;
    rrsig_bad_dsa_t[2] = 3;
    rrsig_bad_dsa_t[3] = 1;
    rrsig_bad_dsa_t.extend_from_slice(b"\x03org\0");
    let mut bad_dsa_bytes = [0x01u8; 41];
    bad_dsa_bytes[0] = 9;
    rrsig_bad_dsa_t.extend_from_slice(&bad_dsa_bytes);

    let mut rrsig_bad_dsa6_t = rrsig_bad_dsa_t.clone();
    rrsig_bad_dsa6_t[2] = 6;

    // M14-5: RRSIG cannot cover Meta-TYPEs TKEY (249) / TSIG (250) / NXNAME (128), and legacy SIG
    // cannot cover ANY (255) or Meta-TYPEs.
    let mut rrsig_covers_tkey = valid_rrsig_org.clone();
    rrsig_covers_tkey[0..2].copy_from_slice(&249u16.to_be_bytes());
    let mut rrsig_covers_tsig = valid_rrsig_org.clone();
    rrsig_covers_tsig[0..2].copy_from_slice(&250u16.to_be_bytes());
    let mut sig_covers_any = vec![0u8; 18];
    sig_covers_any[0..2].copy_from_slice(&255u16.to_be_bytes());
    sig_covers_any[2] = 1;
    sig_covers_any[3] = 1;
    sig_covers_any.extend_from_slice(b"\x03org\0");
    sig_covers_any.extend_from_slice(&[0xaa; 64]);

    // M16-2 & M17-2: RSA KEY/DNSKEY must reject leading zero octets, exponents > 4096 bits,
    // and moduli below minimum significant bit length (511-bit for alg 8, 1023-bit for alg 10).
    let mut dnskey_rsa_leading_zero_exp = vec![0x01, 0x01, 0x03, 0x08, 0x02, 0x00, 0x03];
    dnskey_rsa_leading_zero_exp.extend_from_slice(&[0x81; 64]);
    let mut dnskey_rsa_leading_zero_mod = vec![0x01, 0x01, 0x03, 0x08, 0x01, 0x03, 0x00];
    dnskey_rsa_leading_zero_mod.extend_from_slice(&[0x81; 63]);
    let mut dnskey_rsa_huge_exp = vec![0x01, 0x01, 0x03, 0x08, 0x00, 0x02, 0x01]; // 513-byte exp
    dnskey_rsa_huge_exp.extend_from_slice(&[0x01; 513]);
    dnskey_rsa_huge_exp.extend_from_slice(&[0x81; 64]);
    let mut dnskey_rsa_511bit = vec![0x01, 0x01, 0x03, 0x08, 0x01, 0x03, 0x7f];
    dnskey_rsa_511bit.extend_from_slice(&[0x81; 63]);
    let mut dnskey_rsa512_1023bit = vec![0x01, 0x01, 0x03, 0x0a, 0x01, 0x03, 0x7f];
    dnskey_rsa512_1023bit.extend_from_slice(&[0x81; 127]);
    // L18-4, L19-4 & L20-2: Even RSA modulus, exponent < 3 (e = 1), or exponent >= modulus (e == n).
    let mut dnskey_rsa_even_mod = vec![0x01, 0x01, 0x03, 0x08, 0x01, 0x03];
    dnskey_rsa_even_mod.extend_from_slice(&[0x80; 64]);
    let mut dnskey_rsa_exp1 = vec![0x01, 0x01, 0x03, 0x08, 0x01, 0x01];
    dnskey_rsa_exp1.extend_from_slice(&[0x81; 64]);
    let mut dnskey_rsa_e_eq_n = vec![0x01, 0x01, 0x03, 0x08, 64];
    dnskey_rsa_e_eq_n.extend_from_slice(&[0x81; 64]);
    dnskey_rsa_e_eq_n.extend_from_slice(&[0x81; 64]);

    // L17-4, M19-4 & Claude L19-1: RRSIG signer must identify the exact zone holding the RRset
    // (SOA/NS/DNSKEY/NSEC3PARAM/CDS/CDNSKEY require signer == owner; DS requires strict ancestor).
    let mut rrsig_wrong_signer = valid_rrsig_org.clone();
    rrsig_wrong_signer[19..22].copy_from_slice(b"net");
    let mut rrsig_soa_root_signer = vec![0u8; 18];
    rrsig_soa_root_signer[1] = 6; // SOA
    rrsig_soa_root_signer[2] = 13;
    rrsig_soa_root_signer[3] = 1;
    rrsig_soa_root_signer.push(0); // root signer `.` cannot sign `org.` SOA
    rrsig_soa_root_signer.extend_from_slice(&[0xaa; 64]);
    let mut rrsig_ds_self_signer = valid_rrsig_org.clone();
    rrsig_ds_self_signer[0..2].copy_from_slice(&43u16.to_be_bytes()); // DS at `org.` signed by `org.`

    // M13-4: Legacy SIG (type 24) with algorithm 3 (DSA) requires a 41-byte signature.
    let mut sig_short_dsa = vec![0u8; 18];
    sig_short_dsa[1] = 6; // SOA
    sig_short_dsa[2] = 3; // DSA
    sig_short_dsa[3] = 1;
    sig_short_dsa.extend_from_slice(b"\x03org\0\x00");

    let mut ds_alg1 = vec![0x12, 0x34, 1, 2]; // M12-1: alg 1 ineligible for DS
    ds_alg1.extend_from_slice(&[0xaa; 32]);

    let mut rrsig_reserved_alg4 = vec![0u8; 18];
    rrsig_reserved_alg4[1] = 6;
    rrsig_reserved_alg4[2] = 4; // Reserved IANA algorithm (M11-1)
    rrsig_reserved_alg4[3] = 1;
    rrsig_reserved_alg4.extend_from_slice(b"\x03org\0\xaa");

    let mut valid_nsec3 = vec![0x01, 0x00, 0x00, 0x00, 0x00, 20];
    valid_nsec3.extend_from_slice(&[0xab; 20]);

    let mut bad_flags_nsec3 = valid_nsec3.clone();
    bad_flags_nsec3[1] = 0x02; // M11-3: undefined NSEC3 flag bit set

    for (kind, bad_rdata) in [
        // NSEC: empty RDATA, missing bitmap, compressed Next Domain Name, map_len=0, map_len=33,
        // truncated bitmap, duplicate/decreasing window, trailing zero octet, and M10-6 missing
        // mandatory RRSIG (46) or NSEC (47) bits.
        (47u16, &b""[..]),
        (47, b"\x04next\x03org\0"),
        (47, b"\xc0\x0c\x00\x06\x00\x00\x00\x00\x00\x03"),
        (47, b"\x04next\x03org\0\x00\x00"),
        (47, b"\x04next\x03org\0\x00\x21\x01"),
        (47, b"\x04next\x03org\0\x00\x02\x40"),
        (47, b"\x04next\x03org\0\x01\x01\x40\x01\x01\x40"),
        (47, b"\x04next\x03org\0\x00\x02\x40\x00"),
        (47, b"\x04next\x03org\0\x00\x01\x40"),
        (47, b"\x04next\x03org\0\x00\x06\x00\x00\x00\x00\x00\x01"),
        (47, b"\x04next\x03org\0\x00\x06\x00\x00\x00\x00\x00\x02"),
        // M13-3 & M14-2: NXT with 1-byte bitmap, missing bit 30, trailing zero, or reserved
        // alternate-format bit 0 (0x80).
        (30, b"\x04next\x03org\0\x40"),
        (30, b"\x04next\x03org\0\x40\x00\x00\x01"),
        (30, b"\x04next\x03org\0\x40\x00\x00\x02\x00"),
        (30, b"\x04next\x03org\0\xc0\x00\x00\x02"),
        // M15-5 & M16-3: KEY with truncated DSA payload (`[0, 0, 3, 3]`), reserved protocol 0,
        // NOKEY with trailing bytes, or reserved INDIRECT algorithm 252 (`[0, 0, 3, 0xfc]`).
        (25, b"\x00\x00\x03\x03"),
        (25, b"\x00\x00\x00\x0d"),
        (25, b"\xc0\x00\x03\x03\xaa"),
        (25, b"\x00\x00\x03\xfc"),
        // M16-2, M17-2, L18-4, L19-4 & L20-2: RSA DNSKEY with leading zeros, 513-byte exponent,
        // 511/1023-bit modulus, even modulus (LSB == 0), exponent 1, or e == n.
        (48, dnskey_rsa_leading_zero_exp.as_slice()),
        (48, dnskey_rsa_leading_zero_mod.as_slice()),
        (48, dnskey_rsa_huge_exp.as_slice()),
        (48, dnskey_rsa_511bit.as_slice()),
        (48, dnskey_rsa512_1023bit.as_slice()),
        (48, dnskey_rsa_even_mod.as_slice()),
        (48, dnskey_rsa_exp1.as_slice()),
        (48, dnskey_rsa_e_eq_n.as_slice()),
        // M19-3: NSEC3PARAM with empty RDATA, reserved hash_alg 0, or truncated salt.
        (51, b""),
        (51, b"\x00\x00\x00\x00\x00"),
        (51, b"\x01\x00\x00\x00\x02\xaa"),
        // M20-3 & M20-4: HTTPS with 1-byte port param (RFC 9460 §7.2) and truncated TXT string.
        (65, b"\x00\x01\x00\x00\x03\x00\x01\x50"),
        (16, b"\x03a"),
        // M13-4, M14-4 & M14-5: Legacy SIG with truncated DSA, DSA T=9, or covered ANY (255).
        (24, sig_short_dsa.as_slice()),
        (24, rrsig_bad_dsa_t.as_slice()),
        (24, sig_covers_any.as_slice()),
        // RRSIG: empty, missing sig, compressed signer, short P-256 / RSA512 / SM2 / GOST12 /
        // ML-DSA-44 / MTL-ML-DSA-44 (M12-3/M13-1/M14-1/M15-1), DSA T=9 (M14-4), alg 1 (M12-1),
        // reserved alg 4, bad PRIVATEDNS / PRIVATEOID BER OID (M12-4/M13-2), impossible covered
        // types (M13-5/M14-5), bad labels.
        (46, b""),
        (46, b"\0\x06\x0d\x01\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x03org\0"),
        (
            46,
            b"\0\x06\x0d\x01\0\0\0\0\0\0\0\0\0\0\0\0\0\0\xc0\x0c\xaa",
        ),
        (46, rrsig_short_p256.as_slice()),
        (46, rrsig_bad_labels.as_slice()),
        (46, rrsig_short_rsa512.as_slice()),
        (46, rrsig_short_sm2.as_slice()),
        (46, rrsig_short_gost12.as_slice()),
        (46, rrsig_short_mldsa.as_slice()),
        (46, rrsig_short_mtl.as_slice()),
        (46, rrsig_trunc_mtl_ladder.as_slice()),
        (46, rrsig_nonzero_mtl_flags.as_slice()),
        (46, rrsig_unnegotiated_condensed_mtl.as_slice()),
        (46, mtl_full_mismatched_sid.as_slice()),
        (46, mtl_dup_rungs.as_slice()),
        (46, rrsig_bad_dsa_t.as_slice()),
        (46, rrsig_bad_dsa6_t.as_slice()),
        (46, rrsig_alg1_rsamd5.as_slice()),
        (46, rrsig_privdns_compressed.as_slice()),
        (46, rrsig_privoid_truncated.as_slice()),
        (46, rrsig_privoid_bad_ber.as_slice()),
        (46, rrsig_covers_rrsig.as_slice()),
        (46, rrsig_covers_tkey.as_slice()),
        (46, rrsig_covers_tsig.as_slice()),
        (46, rrsig_wrong_signer.as_slice()),
        (46, rrsig_soa_root_signer.as_slice()),
        (46, rrsig_ds_self_signer.as_slice()),
        (46, rrsig_reserved_alg4.as_slice()),
        // NSEC3: empty, zero hash length, truncated hash, 4-byte SHA-1 hash, non-base32hex owner ("org.").
        (50, b""),
        (50, b"\x01\x00\x00\x00\x00\x00"),
        (50, b"\x01\x00\x00\x00\x00\x14\xaa\xbb"),
        (50, b"\x01\x00\x00\x00\x00\x04\xaa\xbb\xcc\xdd"),
        (50, valid_nsec3.as_slice()),
        // DS: truncated, 1-byte SHA-256 / GOST 2012 / SM3, alg 1 (M12-1), reserved digest 128 (M12-2).
        (43, b"\x12\x34\x0d\x02"),
        (43, b"\x12\x34\x0d\x02\xaa"),
        (43, b"\x12\x34\x17\x05\xaa"),
        (43, b"\x12\x34\x11\x06\xaa"),
        (43, ds_alg1.as_slice()),
        (43, b"\x12\x34\x0d\x80\xaa"),
    ] {
        let mut p = reply(0);
        p[3] = 0x83;
        p[9] = 1;
        rr(&mut p, b"\x03org\0", kind, 60, bad_rdata);
        let err = parse(&p, NAME, ID).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidData, "kind={kind} {err}");
        assert!(!is_nxdomain(&err), "kind={kind} {err}");
    }

    // M15-4: Non-IN (e.g. CHAOS class 3) RRSIG / SIG with impossible covered types must STILL be
    // rejected as InvalidData (RFC 4034 §3 class-independent validation).
    for (kind, bad_rdata) in [
        (46u16, rrsig_covers_tsig.as_slice()),
        (24u16, sig_covers_any.as_slice()),
    ] {
        let mut p = reply(0);
        p[3] = 0x83;
        p[9] = 1;
        rr_class(&mut p, b"\x03org\0", kind, 3, 60, bad_rdata);
        let err = parse(&p, NAME, ID).unwrap_err();
        assert_eq!(
            err.kind(),
            ErrorKind::InvalidData,
            "class=3 kind={kind} {err}"
        );
        assert!(!is_nxdomain(&err));
    }

    // M15-2: RFC 4034 §4.1.2 (updated by RFC 9824 §7.1) & RFC 5155 §3.2.1 require receivers to
    // ignore encountered pseudo-type bits (e.g. OPT bit 41) in NSEC/NSEC3 bitmaps rather than
    // discarding a valid response.
    let mut good_with_nsec_opt = good();
    good_with_nsec_opt[9] = 1; // NSCOUNT=1
    rr(
        &mut good_with_nsec_opt,
        b"\x03org\0",
        47,
        60,
        b"\x04next\x03org\0\x00\x06\x00\x00\x00\x00\x00\x43",
    );
    assert_eq!(
        parse(&good_with_nsec_opt, NAME, ID).unwrap().ips,
        vec![Ipv4Addr::new(1, 1, 1, 1)]
    );

    // M10-4: An Authority NSEC3 whose owner is an ordinary non-hashed label (`example.org`) must
    // fail as InvalidData instead of bypassing NXDOMAIN contradiction detection.
    let mut bad_nsec3_owner = reply(0);
    bad_nsec3_owner[3] = 0x83;
    bad_nsec3_owner[9] = 1;
    rr(&mut bad_nsec3_owner, &QUESTION, 50, 60, &valid_nsec3);
    let err = parse(&bad_nsec3_owner, NAME, ID).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidData);
    assert!(!is_nxdomain(&err));

    // Valid Authority NSEC (with mandatory RRSIG+NSEC bits, including RFC 4470 minimal covering
    // `\x01\x00` Next Domain Name and L9-3 synthesized owner `\).com.`), valid RRSIG, and valid
    // 20-byte SHA-1 NSEC3 with a 32-char Base32hex hashed owner remain accepted as valid NXDOMAIN.
    for (owner_wire, kind, valid_rdata) in [
        (
            &b"\x03org\0"[..],
            47u16,
            &b"\x04next\x03org\0\x00\x06\x40\x00\x00\x00\x00\x03"[..],
        ),
        (
            b"\x01)\x03com\0",
            47,
            b"\x01\x00\x07example\x03org\0\x00\x06\x00\x00\x00\x00\x00\x03",
        ),
        (b"\x03org\0", 46, valid_rrsig_org.as_slice()),
        (b"\x03org\0", 46, mtl_full_valid.as_slice()),
        (
            b"\x200p9mhaveqvm6t7vbl5lop2u3t2rp3tom\x03org\0",
            50,
            valid_nsec3.as_slice(),
        ),
    ] {
        let mut p = reply(0);
        p[3] = 0x83;
        p[9] = 1;
        rr(&mut p, owner_wire, kind, 60, valid_rdata);
        assert!(
            is_nxdomain(&parse(&p, NAME, ID).unwrap_err()),
            "kind={kind} should accept valid DNSSEC denial"
        );
    }

    // M14-3: RFC 2931 §§3–3.2 SIG(0) transaction signatures (`type_covered == 0`) MUST be
    // validated in class ANY (255) as well as class IN (1), restricted to the final Additional RR,
    // and never treated as DNS-name existence evidence.
    let mut sig0_trunc_dsa = vec![0u8; 18];
    sig0_trunc_dsa[2] = 3; // DSA
    sig0_trunc_dsa.extend_from_slice(b"\x03org\0\x00");
    let mut bad_sig0_any = reply(0);
    bad_sig0_any[3] = 0x83;
    bad_sig0_any[11] = 1; // ARCOUNT=1 (final Additional)
    rr_class(&mut bad_sig0_any, &[0], 24, 255, 0, &sig0_trunc_dsa);
    let err = parse(&bad_sig0_any, NAME, ID).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidData);
    assert!(!is_nxdomain(&err));

    let mut sig0_valid_dsa = vec![0u8; 18];
    sig0_valid_dsa[2] = 3; // DSA
    sig0_valid_dsa.extend_from_slice(b"\x03org\0");
    let mut good_dsa_bytes = [0x01u8; 41];
    good_dsa_bytes[0] = 8; // max valid T=8
    sig0_valid_dsa.extend_from_slice(&good_dsa_bytes);

    // Valid final Additional SIG(0) in class ANY (owner `.`) AND class IN (meaningless owner
    // matching denied qname) remain accepted as valid NXDOMAIN.
    for (owner_wire, class) in [(&[0u8][..], 255u16), (&QUESTION[..], 1u16)] {
        let mut ok_sig0 = reply(0);
        ok_sig0[3] = 0x83;
        ok_sig0[11] = 1;
        rr_class(&mut ok_sig0, owner_wire, 24, class, 0, &sig0_valid_dsa);
        assert!(
            is_nxdomain(&parse(&ok_sig0, NAME, ID).unwrap_err()),
            "valid final Additional SIG(0) class={class} should preserve NXDOMAIN"
        );
    }

    // Misplaced SIG(0) in Authority or non-final Additional must fail as InvalidData.
    let mut misplaced_auth_sig0 = reply(0);
    misplaced_auth_sig0[3] = 0x83;
    misplaced_auth_sig0[9] = 1; // NSCOUNT=1
    rr_class(&mut misplaced_auth_sig0, &[0], 24, 1, 0, &sig0_valid_dsa);
    let err = parse(&misplaced_auth_sig0, NAME, ID).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidData);
    assert!(!is_nxdomain(&err));

    let mut non_final_sig0 = reply(0);
    non_final_sig0[3] = 0x83;
    non_final_sig0[11] = 2; // ARCOUNT=2, SIG(0) not last
    rr_class(&mut non_final_sig0, &[0], 24, 255, 0, &sig0_valid_dsa);
    rr(
        &mut non_final_sig0,
        b"\x05other\x03net\0",
        1,
        60,
        &[1, 1, 1, 1],
    );
    let err = parse(&non_final_sig0, NAME, ID).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidData);
    assert!(!is_nxdomain(&err));

    // M15-3 & M16-1: RFC 8945 §5.3 & RFC 2931 §3.1 — `query()` always sends an unsigned A query,
    // so unsolicited TSIG (alone or alongside SIG(0)) must fail as InvalidData and never reach
    // Negative::NxDomain.
    let mut sample_tsig = Vec::new();
    sample_tsig.extend_from_slice(b"\x0bhmac-sha256\0"); // algorithm name
    sample_tsig.extend_from_slice(&[0u8; 6]); // time signed
    sample_tsig.extend_from_slice(&300u16.to_be_bytes()); // fudge
    sample_tsig.extend_from_slice(&16u16.to_be_bytes()); // mac_size = 16
    sample_tsig.extend_from_slice(&[0xaa; 16]); // mac
    sample_tsig.extend_from_slice(&ID.to_be_bytes()); // orig_id
    sample_tsig.extend_from_slice(&0u16.to_be_bytes()); // error = NOERROR
    sample_tsig.extend_from_slice(&0u16.to_be_bytes()); // other_len = 0

    let mut tsig_then_sig0 = reply(0);
    tsig_then_sig0[3] = 0x83;
    tsig_then_sig0[11] = 2; // ARCOUNT=2: TSIG followed by SIG(0)
    rr_class(
        &mut tsig_then_sig0,
        b"\x03key\x03org\0",
        250,
        255,
        0,
        &sample_tsig,
    );
    rr_class(&mut tsig_then_sig0, &[0], 24, 255, 0, &sig0_valid_dsa);
    let err = parse(&tsig_then_sig0, NAME, ID).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidData);
    assert!(!is_nxdomain(&err));

    let mut unsolicited_tsig = reply(0);
    unsolicited_tsig[3] = 0x83;
    unsolicited_tsig[11] = 1; // ARCOUNT=1: unsolicited TSIG on unsigned query
    rr_class(
        &mut unsolicited_tsig,
        b"\x03key\x03org\0",
        250,
        255,
        0,
        &sample_tsig,
    );
    let err = parse(&unsolicited_tsig, NAME, ID).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidData);
    assert!(!is_nxdomain(&err));

    // L16-2: RFC 2930 §§2 & 5.1 — spontaneous Additional TKEY key-deletion notification (mode 5)
    // is accepted regardless of class (ANY=255 or IN=1) and never counts as ownership evidence.
    let mut tkey_del = Vec::new();
    tkey_del.extend_from_slice(b"\x0bhmac-sha256\0"); // algorithm
    tkey_del.extend_from_slice(&[0u8; 8]); // inception + expiration
    tkey_del.extend_from_slice(&5u16.to_be_bytes()); // mode = 5 (key deletion)
    tkey_del.extend_from_slice(&0u16.to_be_bytes()); // error = 0
    tkey_del.extend_from_slice(&0u16.to_be_bytes()); // key_size = 0
    tkey_del.extend_from_slice(&0u16.to_be_bytes()); // other_size = 0

    let mut good_with_tkey = good();
    good_with_tkey[11] = 1;
    rr_class(
        &mut good_with_tkey,
        b"\x03key\x03org\0",
        249,
        255,
        0,
        &tkey_del,
    );
    assert_eq!(
        parse(&good_with_tkey, NAME, ID).unwrap().ips,
        vec![Ipv4Addr::new(1, 1, 1, 1)]
    );

    let mut nxdomain_with_in_tkey = reply(0);
    nxdomain_with_in_tkey[3] = 0x83;
    nxdomain_with_in_tkey[11] = 1;
    rr_class(&mut nxdomain_with_in_tkey, &QUESTION, 249, 1, 0, &tkey_del);
    assert!(is_nxdomain(
        &parse(&nxdomain_with_in_tkey, NAME, ID).unwrap_err()
    ));

    // L17-2: Independent nonzero spontaneous TKEY error (e.g. BADNAME=20) preserves enclosing
    // DNS response classification per RFC 2930 §2.6.
    let mut tkey_del_err = tkey_del.clone();
    tkey_del_err[23..25].copy_from_slice(&20u16.to_be_bytes());
    let mut nxdomain_with_tkey_err = reply(0);
    nxdomain_with_tkey_err[3] = 0x83;
    nxdomain_with_tkey_err[11] = 1;
    rr_class(
        &mut nxdomain_with_tkey_err,
        &QUESTION,
        249,
        1,
        0,
        &tkey_del_err,
    );
    assert!(is_nxdomain(
        &parse(&nxdomain_with_tkey_err, NAME, ID).unwrap_err()
    ));

    // M17-1: Multiple TKEY records in a single DNS response violate RFC 2930 §3.
    let mut dup_tkey = reply(0);
    dup_tkey[3] = 0x83;
    dup_tkey[11] = 2;
    rr_class(&mut dup_tkey, &QUESTION, 249, 1, 0, &tkey_del);
    rr_class(&mut dup_tkey, b"\x03key\x03org\0", 249, 255, 0, &tkey_del);
    let err = parse(&dup_tkey, NAME, ID).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidData);
    assert!(!is_nxdomain(&err));

    // L9-4: Per RFC 5155 §7.2.8, querying the synthetic hashed owner name of an Authority NSEC3
    // proof record (plus its Authority RRSIG covering NSEC3) must remain a valid NXDOMAIN, while
    // querying its parent zone apex ("example.org" when NSEC3 is under "example.org") still fails.
    let hashed_qname = "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom.example.org";
    let mut nsec3_q = query(hashed_qname, ID).unwrap();
    nsec3_q[2..4].copy_from_slice(&0x8183u16.to_be_bytes());
    nsec3_q[9] = 2; // NSCOUNT=2 (NSEC3 + RRSIG covering NSEC3)
    let mut nsec3_rrsig = vec![0u8; 18];
    nsec3_rrsig[1] = 50; // type_covered = NSEC3
    nsec3_rrsig[2] = 13; // ECDSAP256SHA256
    nsec3_rrsig[3] = 3; // 3 labels in hashed_qname
    nsec3_rrsig.extend_from_slice(b"\x07example\x03org\0");
    nsec3_rrsig.extend_from_slice(&[0xcc; 64]);
    rr(&mut nsec3_q, &QUESTION, 50, 60, &valid_nsec3);
    rr(&mut nsec3_q, &QUESTION, 46, 60, &nsec3_rrsig);
    assert!(is_nxdomain(&parse(&nsec3_q, hashed_qname, ID).unwrap_err()));

    // L18-1: Valid asterisk-named zone apex (`*.other.net.`, RFC 4592 §4.1 & RFC 4034 §3.1.3)
    // has `labels = 2` (excluding leading `*`) and must be accepted.
    let mut star_apex_rrsig = vec![0u8; 18];
    star_apex_rrsig[1] = 6; // SOA
    star_apex_rrsig[2] = 13; // ECDSAP256SHA256
    star_apex_rrsig[3] = 2; // excludes leading `*`
    star_apex_rrsig.extend_from_slice(b"\x01*\x05other\x03net\0");
    star_apex_rrsig.extend_from_slice(&[0xaa; 64]);
    let mut star_apex_p = reply(0);
    star_apex_p[3] = 0x83;
    star_apex_p[9] = 1;
    rr(
        &mut star_apex_p,
        b"\x01*\x05other\x03net\0",
        46,
        60,
        &star_apex_rrsig,
    );
    assert!(is_nxdomain(&parse(&star_apex_p, NAME, ID).unwrap_err()));

    // L19-1: Strict descendant of an asterisk-named zone (`www.*.other.net.` signed by
    // `*.other.net.`) MUST retain all 3 signer labels (`labels=2` must fail).
    let mut star_desc_rrsig = vec![0u8; 18];
    star_desc_rrsig[1] = 1; // A
    star_desc_rrsig[2] = 13;
    star_desc_rrsig[3] = 2; // too small for strict descendant of 3-label signer `*.other.net.`
    star_desc_rrsig.extend_from_slice(b"\x01*\x05other\x03net\0");
    star_desc_rrsig.extend_from_slice(&[0xaa; 64]);
    let mut star_desc_p = reply(0);
    star_desc_p[3] = 0x83;
    star_desc_p[9] = 1;
    rr(
        &mut star_desc_p,
        b"\x03www\x01*\x05other\x03net\0",
        46,
        60,
        &star_desc_rrsig,
    );
    let err = parse(&star_desc_p, NAME, ID).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidData);
    assert!(!is_nxdomain(&err));

    // M20-2: RFC 5155 §4.1.2 requires receivers to ignore nonzero-flag NSEC3PARAM records rather
    // than discarding the enclosing response.
    let mut good_with_nsec3param_flag = good();
    good_with_nsec3param_flag[11] = 1;
    rr(
        &mut good_with_nsec3param_flag,
        b"\x03org\0",
        51,
        60,
        &[1, 1, 0, 0, 0],
    );
    assert_eq!(
        parse(&good_with_nsec3param_flag, NAME, ID).unwrap().ips,
        vec![Ipv4Addr::new(1, 1, 1, 1)]
    );

    // L19-2 & L20-1: Orphan Authority RRSIG(NSEC3) at a non-Base32hex (`www.example.org.`) or
    // noncanonical padded Base32hex (`01.example.org.`) owner must fail as InvalidData.
    for bad_owner in [&b"\x03www\xc0\x0c"[..], b"\x0201\xc0\x0c"] {
        let mut bad_orphan_nsec3_sig = good();
        bad_orphan_nsec3_sig[9] = 1;
        rr(&mut bad_orphan_nsec3_sig, bad_owner, 46, 60, &nsec3_rrsig);
        assert_eq!(
            parse(&bad_orphan_nsec3_sig, NAME, ID).unwrap_err().kind(),
            ErrorKind::InvalidData,
            "{bad_owner:?}"
        );
    }

    // M18-2: Authority RRSIG covering NSEC3 MUST have signer equal to `owner.parent()` (the exact
    // NSEC3 zone apex per RFC 5155 §3); an ancestor signer like `org.` must fail as InvalidData.
    let mut bad_nsec3_signer_rrsig = vec![0u8; 18];
    bad_nsec3_signer_rrsig[1] = 50; // NSEC3
    bad_nsec3_signer_rrsig[2] = 13;
    bad_nsec3_signer_rrsig[3] = 3;
    bad_nsec3_signer_rrsig.extend_from_slice(b"\x03org\0"); // parent-of-parent, not example.org!
    bad_nsec3_signer_rrsig.extend_from_slice(&[0xcc; 64]);
    let mut bad_nsec3_signer_q = query(hashed_qname, ID).unwrap();
    bad_nsec3_signer_q[2..4].copy_from_slice(&0x8183u16.to_be_bytes());
    bad_nsec3_signer_q[9] = 2;
    rr(&mut bad_nsec3_signer_q, &QUESTION, 50, 60, &valid_nsec3);
    rr(
        &mut bad_nsec3_signer_q,
        &QUESTION,
        46,
        60,
        &bad_nsec3_signer_rrsig,
    );
    let err = parse(&bad_nsec3_signer_q, hashed_qname, ID).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidData);
    assert!(!is_nxdomain(&err));

    // M11-3: An Authority NSEC3 with undefined flag bits set (`0x02`) must fail as InvalidData.
    let mut bad_flag_q = query(hashed_qname, ID).unwrap();
    bad_flag_q[2..4].copy_from_slice(&0x8183u16.to_be_bytes());
    bad_flag_q[9] = 1;
    rr(&mut bad_flag_q, &QUESTION, 50, 60, &bad_flags_nsec3);
    let err = parse(&bad_flag_q, hashed_qname, ID).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidData);
    assert!(!is_nxdomain(&err));

    // M11-2: An orphan Authority RRSIG covering type 50 at an impossible 33-char Base32hex owner
    // (without a matching validated Authority NSEC3) must NOT bypass NXDOMAIN contradiction checks.
    let bad_b32_qname = format!("{}.example.org", "a".repeat(33));
    let mut orphan_rrsig_q = query(&bad_b32_qname, ID).unwrap();
    orphan_rrsig_q[2..4].copy_from_slice(&0x8183u16.to_be_bytes());
    orphan_rrsig_q[9] = 1;
    rr(&mut orphan_rrsig_q, &QUESTION, 46, 60, &nsec3_rrsig);
    let err = parse(&orphan_rrsig_q, &bad_b32_qname, ID).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidData);
    assert!(!is_nxdomain(&err));

    // Conversely, an Authority NSEC3 under `example.org` proves zone `example.org` exists, so
    // NXDOMAIN for `example.org` itself is rejected.
    let mut apex_conflict = reply(0);
    apex_conflict[3] = 0x83;
    apex_conflict[9] = 1;
    rr(
        &mut apex_conflict,
        b"\x200p9mhaveqvm6t7vbl5lop2u3t2rp3tom\xc0\x0c",
        50,
        60,
        &valid_nsec3,
    );
    let err = parse(&apex_conflict, NAME, ID).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidData);
    assert!(!is_nxdomain(&err));
}
