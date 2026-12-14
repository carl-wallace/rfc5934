//! Verifies real DoD InstallRoot streams with the `installroot` feature.
//!
//! `DoD.ir4` and `JITC.ir4` are committed test vectors; `ECA.ir4` and `WCF.ir4` come from
//! `tests/fetch-fixtures.sh`, and a test skips a stream that is absent. The timestamp authority is
//! validated as of now with its revocation status fetched, so these tests reach Sectigo's OCSP
//! responder or CRLs. The anchors in `tests/anchors/` are the ones DISA's streams chain to: the DoD roots
//! for the signer, and Sectigo's timestamping root (the self-signed R46) for the timestamp
//! authority.

#![cfg(feature = "installroot")]

use std::sync::Arc;

use certval::{
    CertFile, CertVector, CertificationPathSettings, NoFetcher, ObjectIdentifierSet,
    PkiEnvironment, TaSource,
};
use certval_cms::CmsEnvironment;
use const_oid::db::rfc5912::ID_KP_CODE_SIGNING;
use der::{Decode, Encode, Header, Length, Tag, TagNumber, Tagged};
use rfc5934::signed::{RevocationInfo, SignedData};
use rfc5934::verify::{
    signer_names, stapled_revocation, verify_message, verify_stream, InstallRootEnvironment,
    VerifyError, ID_RI_OCSP_RESPONSE,
};
use rfc5934::ContentCollection;

const DOD_ROOTS: &[&[u8]] = &[
    include_bytes!("anchors/DoD_Root_CA_3.der"),
    include_bytes!("anchors/DoD_Root_CA_4.der"),
    include_bytes!("anchors/DoD_Root_CA_5.der"),
    include_bytes!("anchors/DoD_Root_CA_6.der"),
];
const TIMESTAMP_ROOTS: &[&[u8]] = &[include_bytes!(
    "anchors/Sectigo_Public_Time_Stamping_Root_R46.der"
)];

/// A populated environment trusting `roots`.
fn trusting(roots: &[&[u8]]) -> PkiEnvironment {
    let mut tas = TaSource::new();
    for (i, der) in roots.iter().enumerate() {
        tas.push(CertFile {
            filename: format!("anchor {i}"),
            bytes: der.to_vec(),
        });
    }
    tas.initialize().expect("the anchors load");
    let mut pe = PkiEnvironment::default();
    pe.populate_5280_pki_environment();
    pe.add_trust_anchor_source(Box::new(tas));
    pe
}

/// DISA's streams: signed under the DoD roots for code signing (required of the signer only),
/// timestamped by Sectigo.
fn environment() -> InstallRootEnvironment {
    with_signer_roots(DOD_ROOTS)
}

/// As [`environment`], with the signer's chain required to end at `roots` instead.
fn with_signer_roots(roots: &[&[u8]]) -> InstallRootEnvironment {
    let mut signer_settings = CertificationPathSettings::new();
    let mut ekus = ObjectIdentifierSet::new();
    ekus.insert(ID_KP_CODE_SIGNING);
    signer_settings.set_extended_key_usage_from_oid_set(ekus);
    signer_settings.set_extended_key_usage_path(false);
    let mut timestamps = CmsEnvironment::new();
    timestamps.set_pki_environment(Arc::new(trusting(TIMESTAMP_ROOTS)));
    InstallRootEnvironment {
        signer: trusting(roots),
        signer_settings,
        timestamps,
        timestamp_settings: CertificationPathSettings::new(),
        require_timestamp: true,
    }
}

fn stream(name: &str) -> Option<Vec<u8>> {
    let path = format!("{}/tests/fixtures/{name}.ir4", env!("CARGO_MANIFEST_DIR"));
    match std::fs::read(&path) {
        Ok(bytes) => Some(bytes),
        Err(_) => {
            eprintln!("skipping {name}: no fixture at {path} (run tests/fetch-fixtures.sh)");
            None
        }
    }
}

/// The first member of a stream, as a `SignedData`.
fn first_member(raw: &[u8]) -> SignedData {
    let collection = ContentCollection::from_der(raw).expect("a content collection");
    collection.0[0]
        .content
        .decode_as()
        .expect("member 0 is a SignedData")
}

/// A TLV with `tag` around `body`.
fn tlv(tag: Tag, body: &[u8]) -> Vec<u8> {
    let mut out = Header::new(tag, Length::try_from(body.len()).unwrap())
        .to_der()
        .unwrap();
    out.extend_from_slice(body);
    out
}

const OTHER: Tag = Tag::ContextSpecific {
    constructed: true,
    number: TagNumber(1),
};

#[tokio::test]
async fn every_member_of_every_stream_verifies() {
    let mut env = environment();
    for name in ["DoD", "ECA", "JITC", "WCF"] {
        let Some(raw) = stream(name) else { continue };
        let members = verify_stream(&mut env, &raw, &mut NoFetcher)
            .await
            .unwrap_or_else(|e| panic!("{name}.ir4 does not verify: {e}"));
        assert!(!members.is_empty(), "{name}.ir4 has members");
        assert!(
            members.iter().all(|m| m.timestamped_at.is_some()),
            "every member of {name}.ir4 is timestamped"
        );
        assert!(!signer_names(&members).is_empty());
    }
}

/// The same member with its OCSP responses moved into the RFC 5940 form, `other [1]
/// OtherRevocationInfoFormat` with `id-ri-ocsp-response`, still verifies. The `crls` field is
/// outside the signature, so rewriting it leaves the signature intact.
#[tokio::test]
async fn stapled_ocsp_in_the_rfc_5940_form_verifies() {
    let Some(raw) = stream("JITC") else { return };
    let mut sd = first_member(&raw);
    let Some(RevocationInfo::BareOcspResponses(responses)) = sd.revocation_info().unwrap() else {
        panic!("JITC.ir4 staples bare OCSP responses");
    };

    let mut entries = vec![];
    for response in &responses {
        let mut body = ID_RI_OCSP_RESPONSE.to_der().unwrap();
        body.extend(response.to_der().unwrap());
        entries.extend(tlv(OTHER, &body));
    }
    sd.crls = Some(tlv(OTHER, &entries));

    let Some(RevocationInfo::Conformant(read)) = sd.revocation_info().unwrap() else {
        panic!("the rewritten field reads as conformant");
    };
    assert_eq!(responses.len(), read.len());
    let stapled = stapled_revocation(&sd).unwrap();
    assert_eq!(responses.len(), stapled.ocsp_responses.len());
    assert!(stapled.crls.is_empty());

    verify_message(&mut environment(), &sd, &mut NoFetcher)
        .await
        .expect("the RFC 5940 form verifies");
}

#[tokio::test]
async fn a_member_chaining_to_none_of_the_signer_anchors_is_refused() {
    let Some(raw) = stream("JITC") else { return };
    let sd = first_member(&raw);
    let mut wrong = with_signer_roots(TIMESTAMP_ROOTS);
    let err = verify_message(&mut wrong, &sd, &mut NoFetcher)
        .await
        .expect_err("wrong anchors");
    assert!(
        matches!(
            err,
            VerifyError::NoPathToAnchor {
                what: "the message's signer",
                ..
            }
        ),
        "{err}"
    );
}

#[tokio::test]
async fn a_member_stapling_nothing_is_refused() {
    let Some(raw) = stream("JITC") else { return };
    let mut sd = first_member(&raw);
    sd.crls = None;
    let err = verify_message(&mut environment(), &sd, &mut NoFetcher)
        .await
        .expect_err("nothing stapled");
    assert!(matches!(err, VerifyError::NoStapledRevocation), "{err}");
}

#[tokio::test]
async fn a_member_whose_content_changed_is_refused() {
    let Some(raw) = stream("JITC") else { return };
    let mut sd = first_member(&raw);
    let content = sd.encap_content_info.econtent.as_mut().unwrap();
    let mut bytes = content.value().to_vec();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    *content = der::Any::new(content.tag(), bytes).unwrap();
    let err = verify_message(&mut environment(), &sd, &mut NoFetcher)
        .await
        .expect_err("changed content");
    assert!(
        matches!(err, VerifyError::MessageDigestMismatch { .. }),
        "{err}"
    );
}
