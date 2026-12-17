//! Chain validation: what is accepted, and what a server can try to make us
//! accept.
//!
//! Every case builds its own chain with `rcgen`, so a rule that stops being
//! enforced makes a test fail rather than letting a real leaf through.

use rcgen::{
    date_time_ymd, BasicConstraints, CertificateParams, DnType, IsCa, KeyPair, KeyUsagePurpose,
    SanType,
};
use wtls::chain::name_matches;
use wtls::Roots;
use wtls::Verifier;

const HOST: &str = "example.test";

struct Chain {
    roots: Roots,
    leaf: Vec<u8>,
    intermediate: Vec<u8>,
    root: Vec<u8>,
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

fn ca(name: &str, is_ca: bool) -> (CertificateParams, KeyPair) {
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = if is_ca {
        IsCa::Ca(BasicConstraints::Unconstrained)
    } else {
        IsCa::ExplicitNoCa
    };
    params.distinguished_name.push(DnType::CommonName, name);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    (params, KeyPair::generate().unwrap())
}

/// A name no other chain uses, so a chain is only ever matched by its own root.
fn unique(name: &str) -> String {
    use std::sync::atomic::{AtomicU32, Ordering};
    static N: AtomicU32 = AtomicU32::new(0);
    format!("{name} {}", N.fetch_add(1, Ordering::Relaxed))
}

/// A root, an intermediate under it, and a leaf for `names`.
fn chain_for(names: &[&str]) -> Chain {
    chain_with(
        CertificateParams::new(names.iter().map(|n| n.to_string()).collect::<Vec<_>>()).unwrap(),
    )
}

/// The same chain, with a leaf whose subject alternative name is an address.
/// Addresses do not go through `CertificateParams::new`, which reads every
/// string as a DNS name.
fn chain_for_addresses(addresses: &[&str]) -> Chain {
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    for address in addresses {
        params
            .subject_alt_names
            .push(SanType::IpAddress(address.parse().unwrap()));
    }
    chain_with(params)
}

fn chain_with(leaf_params: CertificateParams) -> Chain {
    let (root_params, root_key) = ca(&unique("wtls test root"), true);
    let root = root_params.self_signed(&root_key).unwrap();

    let (int_params, int_key) = ca(&unique("wtls test intermediate"), true);
    let intermediate = int_params.signed_by(&int_key, &root, &root_key).unwrap();

    let leaf_key = KeyPair::generate().unwrap();
    let leaf = leaf_params
        .signed_by(&leaf_key, &intermediate, &int_key)
        .unwrap();

    Chain {
        roots: Roots::from_certs([root.der().to_vec()]).unwrap(),
        leaf: leaf.der().to_vec(),
        intermediate: intermediate.der().to_vec(),
        root: root.der().to_vec(),
    }
}

#[test]
fn a_chain_up_to_a_pinned_root_is_accepted() {
    let chain = chain_for(&[HOST]);
    chain
        .roots
        .verify(
            HOST,
            now(),
            &[chain.leaf.clone(), chain.intermediate.clone()],
            None,
        )
        .expect("a good chain");
}

#[test]
fn a_chain_that_includes_the_root_is_accepted() {
    let chain = chain_for(&[HOST]);
    chain
        .roots
        .verify(
            HOST,
            now(),
            &[
                chain.leaf.clone(),
                chain.intermediate.clone(),
                chain.root.clone(),
            ],
            None,
        )
        .expect("a good chain with its root");
}

#[test]
fn a_chain_under_an_unknown_root_is_refused() {
    let chain = chain_for(&[HOST]);
    let other = chain_for(&[HOST]);
    let error = other
        .roots
        .verify(
            HOST,
            now(),
            &[chain.leaf.clone(), chain.intermediate.clone()],
            None,
        )
        .unwrap_err();
    assert_eq!(error.message, "no trusted root for this chain");
}

#[test]
fn a_leaf_for_another_host_is_refused() {
    let chain = chain_for(&["other.test"]);
    let error = chain
        .roots
        .verify(
            HOST,
            now(),
            &[chain.leaf.clone(), chain.intermediate.clone()],
            None,
        )
        .unwrap_err();
    assert_eq!(error.message, "certificate does not name this host");
}

#[test]
fn a_leaf_without_a_subject_alternative_name_is_refused() {
    let chain = chain_for(&[]);
    assert!(chain
        .roots
        .verify(
            HOST,
            now(),
            &[chain.leaf.clone(), chain.intermediate.clone()],
            None
        )
        .is_err());
}

/// The IP branch of the name check: a host that parses as an address is
/// matched against the certificate's IP SANs as bytes, and never against its
/// DNS names. Every case below is silent in both directions if the branch
/// regresses — a site that should load is refused, or a loosened comparison
/// accepts an address the certificate does not name.
#[test]
fn a_leaf_naming_an_address_is_accepted_for_that_address() {
    let chain = chain_for_addresses(&["127.0.0.1"]);
    chain
        .roots
        .verify(
            "127.0.0.1",
            now(),
            &[chain.leaf.clone(), chain.intermediate.clone()],
            None,
        )
        .expect("the address the certificate names");
}

#[test]
fn a_leaf_naming_an_address_is_refused_for_another_in_the_same_subnet() {
    let chain = chain_for_addresses(&["127.0.0.1"]);
    let error = chain
        .roots
        .verify(
            "127.0.0.2",
            now(),
            &[chain.leaf.clone(), chain.intermediate.clone()],
            None,
        )
        .unwrap_err();
    assert_eq!(error.message, "certificate does not name this address");
}

#[test]
fn a_v6_host_does_not_match_a_v4_address_in_the_certificate() {
    let chain = chain_for_addresses(&["127.0.0.1"]);
    let error = chain
        .roots
        .verify(
            "::1",
            now(),
            &[chain.leaf.clone(), chain.intermediate.clone()],
            None,
        )
        .unwrap_err();
    assert_eq!(error.message, "certificate does not name this address");
}

#[test]
fn a_v6_address_is_matched_by_its_own_sixteen_octets() {
    let chain = chain_for_addresses(&["::1"]);
    let presented = [chain.leaf.clone(), chain.intermediate.clone()];
    chain
        .roots
        .verify("::1", now(), &presented, None)
        .expect("the address the certificate names");
    let error = chain
        .roots
        .verify("::2", now(), &presented, None)
        .unwrap_err();
    assert_eq!(error.message, "certificate does not name this address");
}

#[test]
fn a_leaf_naming_only_a_host_is_refused_when_the_host_is_an_address() {
    let chain = chain_for(&[HOST]);
    let error = chain
        .roots
        .verify(
            "127.0.0.1",
            now(),
            &[chain.leaf.clone(), chain.intermediate.clone()],
            None,
        )
        .unwrap_err();
    assert_eq!(error.message, "certificate does not name this address");
}

#[test]
fn a_wildcard_covers_exactly_one_label() {
    assert!(name_matches("*.example.test", "a.example.test"));
    assert!(!name_matches("*.example.test", "a.b.example.test"));
    assert!(!name_matches("*.example.test", "example.test"));
    assert!(name_matches("example.test", "EXAMPLE.test"));
    assert!(!name_matches("ex*ample.test", "example.test"));
    assert!(!name_matches("*.*.test", "a.b.test"));
}

#[test]
fn a_wildcard_leaf_works_for_a_subdomain_and_not_the_apex() {
    let chain = chain_for(&["*.example.test"]);
    let presented = [chain.leaf.clone(), chain.intermediate.clone()];
    chain
        .roots
        .verify("a.example.test", now(), &presented, None)
        .expect("subdomain");
    assert!(chain
        .roots
        .verify("example.test", now(), &presented, None)
        .is_err());
    assert!(chain
        .roots
        .verify("a.b.example.test", now(), &presented, None)
        .is_err());
}

#[test]
fn an_expired_leaf_is_refused() {
    let (root_params, root_key) = ca(&unique("wtls test root"), true);
    let root = root_params.self_signed(&root_key).unwrap();

    let mut leaf_params = CertificateParams::new(vec![HOST.to_string()]).unwrap();
    leaf_params.not_before = date_time_ymd(2020, 1, 1);
    leaf_params.not_after = date_time_ymd(2020, 2, 1);
    let leaf_key = KeyPair::generate().unwrap();
    let leaf = leaf_params.signed_by(&leaf_key, &root, &root_key).unwrap();

    let roots = Roots::from_certs([root.der().to_vec()]).unwrap();
    let error = roots
        .verify(HOST, now(), &[leaf.der().to_vec()], None)
        .unwrap_err();
    assert_eq!(error.message, "certificate has expired");
}

#[test]
fn a_certificate_that_is_not_valid_yet_is_refused() {
    let (root_params, root_key) = ca(&unique("wtls test root"), true);
    let root = root_params.self_signed(&root_key).unwrap();

    let mut leaf_params = CertificateParams::new(vec![HOST.to_string()]).unwrap();
    leaf_params.not_before = date_time_ymd(2099, 1, 1);
    leaf_params.not_after = date_time_ymd(2099, 2, 1);
    let leaf_key = KeyPair::generate().unwrap();
    let leaf = leaf_params.signed_by(&leaf_key, &root, &root_key).unwrap();

    let roots = Roots::from_certs([root.der().to_vec()]).unwrap();
    let error = roots
        .verify(HOST, now(), &[leaf.der().to_vec()], None)
        .unwrap_err();
    assert_eq!(error.message, "certificate is not valid yet");
}

#[test]
fn an_issuer_that_is_not_a_ca_is_refused() {
    let (root_params, root_key) = ca(&unique("wtls test root"), true);
    let root = root_params.self_signed(&root_key).unwrap();

    // A leaf pretending to be an intermediate: it signs a certificate but is
    // not allowed to issue one.
    let (not_ca_params, not_ca_key) = ca("not a CA", false);
    let not_ca = not_ca_params
        .signed_by(&not_ca_key, &root, &root_key)
        .unwrap();

    let leaf_params = CertificateParams::new(vec![HOST.to_string()]).unwrap();
    let leaf_key = KeyPair::generate().unwrap();
    let leaf = leaf_params
        .signed_by(&leaf_key, &not_ca, &not_ca_key)
        .unwrap();

    let roots = Roots::from_certs([root.der().to_vec()]).unwrap();
    let error = roots
        .verify(
            HOST,
            now(),
            &[leaf.der().to_vec(), not_ca.der().to_vec()],
            None,
        )
        .unwrap_err();
    assert_eq!(error.message, "issuer is not a CA");
}

#[test]
fn a_tampered_intermediate_is_refused() {
    let chain = chain_for(&[HOST]);
    let mut broken = chain.intermediate.clone();
    // The last byte is inside the signature, so the certificate still parses
    // and the chain still matches by name: only the signature can catch it.
    let last = broken.len() - 1;
    broken[last] ^= 0x01;

    let error = chain
        .roots
        .verify(HOST, now(), &[chain.leaf.clone(), broken], None)
        .unwrap_err();
    assert_eq!(error.message, "the signature did not verify");
}

#[test]
fn a_path_that_does_not_chain_is_refused() {
    let one = chain_for(&[HOST]);
    let other = chain_for(&[HOST]);
    let error = one
        .roots
        .verify(
            HOST,
            now(),
            &[one.leaf.clone(), other.intermediate.clone()],
            None,
        )
        .unwrap_err();
    assert_eq!(error.message, "the chain does not chain");
}

#[test]
fn a_single_leaf_under_a_pinned_root_is_accepted() {
    let (root_params, root_key) = ca(&unique("wtls test root"), true);
    let root = root_params.self_signed(&root_key).unwrap();

    let leaf_params = CertificateParams::new(vec![HOST.to_string()]).unwrap();
    let leaf_key = KeyPair::generate().unwrap();
    let leaf = leaf_params.signed_by(&leaf_key, &root, &root_key).unwrap();

    let roots = Roots::from_certs([root.der().to_vec()]).unwrap();
    roots
        .verify(HOST, now(), &[leaf.der().to_vec()], None)
        .expect("a leaf signed by the pinned root");
}

#[test]
fn the_mozilla_store_is_loaded() {
    let roots = Roots::webpki();
    assert!(
        roots.len() > 100,
        "webpki-roots should carry the Mozilla store"
    );
}

#[test]
fn an_empty_chain_is_refused() {
    let chain = chain_for(&[HOST]);
    let error = chain.roots.verify(HOST, now(), &[], None).unwrap_err();
    assert_eq!(error.message, "server sent no certificate");
}

/// A CA issued with pathLenConstraint = 0 may sign leaves only: the sub-CA it
/// signs here makes the path one intermediate longer than the CA allowed.
/// Before the constraint was read at all, this chain verified.
#[test]
fn a_path_len_0_intermediate_may_not_sign_another_ca() {
    let chain = chain_with_path_len(Some(0), true);
    let error = chain
        .roots
        .verify(
            HOST,
            now(),
            &[
                chain.leaf.clone(),
                chain.sub.clone(),
                chain.intermediate.clone(),
            ],
            None,
        )
        .unwrap_err();
    assert_eq!(error.message, "the path is longer than the issuer allows");
}

/// The same shape at the limit: pathLenConstraint = 1 allows exactly one
/// intermediate below it, so this path is accepted. It is the companion run
/// that keeps the refusal above from being a check that refuses everything.
#[test]
fn a_path_len_1_intermediate_may_sign_one_ca() {
    let chain = chain_with_path_len(Some(1), true);
    chain
        .roots
        .verify(
            HOST,
            now(),
            &[
                chain.leaf.clone(),
                chain.sub.clone(),
                chain.intermediate.clone(),
            ],
            None,
        )
        .expect("one intermediate under a pathLen 1 CA");
}

/// A pathLenConstraint = 0 CA signs the leaf directly, which is what the
/// constraint is for: no intermediate below it, so nothing to refuse.
#[test]
fn a_path_len_0_intermediate_may_sign_a_leaf() {
    let chain = chain_with_path_len(Some(0), false);
    let roots = Roots::from_certs([chain.root.clone()]).unwrap();
    roots
        .verify(
            HOST,
            now(),
            &[chain.leaf.clone(), chain.intermediate.clone()],
            None,
        )
        .expect("a leaf directly under a pathLen 0 CA");
}

struct Limited {
    roots: Roots,
    leaf: Vec<u8>,
    sub: Vec<u8>,
    intermediate: Vec<u8>,
    root: Vec<u8>,
}

/// root (unconstrained) -> intermediate (pathLen `limit`) -> [sub-CA ->] leaf.
fn chain_with_path_len(limit: Option<u8>, sub_ca: bool) -> Limited {
    let (root_params, root_key) = ca(&unique("wtls test root"), true);
    let root = root_params.self_signed(&root_key).unwrap();

    let mut int_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    int_params.is_ca = IsCa::Ca(match limit {
        Some(limit) => BasicConstraints::Constrained(limit),
        None => BasicConstraints::Unconstrained,
    });
    int_params
        .distinguished_name
        .push(DnType::CommonName, unique("wtls path-len intermediate"));
    int_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let int_key = KeyPair::generate().unwrap();
    let intermediate = int_params.signed_by(&int_key, &root, &root_key).unwrap();

    let (sub_params, sub_key) = ca(&unique("wtls sub-CA"), true);
    let sub = sub_params
        .signed_by(&sub_key, &intermediate, &int_key)
        .unwrap();

    let leaf_params = CertificateParams::new(vec![HOST.to_string()]).unwrap();
    let leaf_key = KeyPair::generate().unwrap();
    let leaf = if sub_ca {
        leaf_params.signed_by(&leaf_key, &sub, &sub_key).unwrap()
    } else {
        leaf_params
            .signed_by(&leaf_key, &intermediate, &int_key)
            .unwrap()
    };

    Limited {
        roots: Roots::from_certs([root.der().to_vec()]).unwrap(),
        leaf: leaf.der().to_vec(),
        sub: sub.der().to_vec(),
        intermediate: intermediate.der().to_vec(),
        root: root.der().to_vec(),
    }
}
