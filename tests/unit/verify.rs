//! Why the time of interest is the timestamp's and not the machine's. These reach `chain_to`
//! directly to run the same checks at a time `verify_message` would never choose, which is the
//! only way to show the choice does anything. They skip without the fetched fixtures.

use super::*;
use certval::{CertFile, CertVector, NoFetcher, ObjectIdentifierSet, TaSource};
use const_oid::db::rfc5912::ID_KP_CODE_SIGNING;
use std::sync::Arc;

const DOD_ROOTS: &[&[u8]] = &[
    include_bytes!("../anchors/DoD_Root_CA_3.der"),
    include_bytes!("../anchors/DoD_Root_CA_4.der"),
    include_bytes!("../anchors/DoD_Root_CA_5.der"),
    include_bytes!("../anchors/DoD_Root_CA_6.der"),
];
const TIMESTAMP_ROOTS: &[&[u8]] = &[include_bytes!(
    "../anchors/Sectigo_Public_Time_Stamping_Root_R46.der"
)];

/// `JITC.ir4` member 0's verified `genTime`, 2025-02-03T16:06:01Z.
const JITC_GEN_TIME: u64 = 1_738_598_761;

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

/// Code signing, required of the signer only.
fn signer_settings() -> CertificationPathSettings {
    let mut settings = CertificationPathSettings::new();
    let mut ekus = ObjectIdentifierSet::new();
    ekus.insert(ID_KP_CODE_SIGNING);
    settings.set_extended_key_usage_from_oid_set(ekus);
    settings.set_extended_key_usage_path(false);
    settings
}

fn installroot_environment() -> InstallRootEnvironment {
    let mut timestamps = CmsEnvironment::new();
    timestamps.set_pki_environment(Arc::new(trusting(TIMESTAMP_ROOTS)));
    InstallRootEnvironment {
        signer: trusting(DOD_ROOTS),
        signer_settings: signer_settings(),
        timestamps,
        timestamp_settings: CertificationPathSettings::new(),
        require_timestamp: true,
    }
}

/// The first member of `JITC.ir4`, the oldest stream (timestamped 2025-02-03), with its
/// signature verified; `None` without the fixture.
fn signed_member() -> Option<(PkiEnvironment, SignedData, Certificate)> {
    let path = format!("{}/tests/fixtures/JITC.ir4", env!("CARGO_MANIFEST_DIR"));
    let Ok(bytes) = std::fs::read(&path) else {
        std::eprintln!("skipping: no fixture at {path} (run tests/fetch-fixtures.sh)");
        return None;
    };
    let pe = trusting(DOD_ROOTS);
    let collection = ContentCollection::from_der(&bytes).expect("a content collection");
    let sd: SignedData = collection.0[0]
        .content
        .decode_as()
        .expect("member 0 is a SignedData");
    let signer = verify_message_signature(&pe, &sd).expect("member 0's signature verifies");
    Some((pe, sd, signer))
}

/// Validating as of now fails, because the stapled responses went stale long ago; validating
/// as of the verified timestamp succeeds on the same data. The filed count is asserted too:
/// "2 of 2 filed" is stale data, while "0 of 2 filed" would be a `CertID` matcher that had
/// stopped matching, the same failure for a different reason. Reaches the network, for the
/// timestamp authority's revocation status.
#[tokio::test]
async fn a_current_time_of_interest_fails_on_stale_stapled_revocation() {
    let Some((pe, sd, signer)) = signed_member() else {
        return;
    };
    let stapled = stapled_revocation(&sd).expect("JITC.ir4 staples revocation information");
    assert_eq!(
        2,
        stapled.ocsp_responses.len(),
        "a response for each position in the signer's chain"
    );

    let member = verify_message(&mut installroot_environment(), &sd, &mut NoFetcher)
        .await
        .expect("the member verifies as of its own timestamp");
    assert_eq!(
        Some(JITC_GEN_TIME),
        member.timestamped_at.map(|t| t.as_unix_secs())
    );

    let err = chain_to(
        &pe,
        &signer_settings(),
        &signer,
        sd.certificates.as_ref(),
        TimeOfInterest::now(),
        &stapled,
    )
    .expect_err("a stream must not validate now on stale revocation data")
    .to_string();
    assert!(
        err.contains("RevocationStatusNotDetermined"),
        "expected an undetermined revocation status, got: {err}"
    );
    assert!(
        err.contains("2 of 2 stapled response(s) filed"),
        "the stapled responses must still match the chain: {err}"
    );
}

/// With nothing stapled there is nothing to determine a status from, and the chain fails even
/// as of the timestamp that dates the signature.
#[test]
fn a_member_without_stapled_revocation_data_does_not_chain() {
    let Some((pe, sd, signer)) = signed_member() else {
        return;
    };
    let err = chain_to(
        &pe,
        &signer_settings(),
        &signer,
        sd.certificates.as_ref(),
        TimeOfInterest::from_unix_secs(JITC_GEN_TIME).unwrap(),
        &StapledRevocation::default(),
    )
    .expect_err("without revocation data no status can be determined")
    .to_string();
    assert!(
        err.contains("RevocationStatusNotDetermined") && err.contains("0 of 0"),
        "expected an undetermined status with nothing filed, got: {err}"
    );
}
