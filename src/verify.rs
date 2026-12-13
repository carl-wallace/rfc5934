//! Verifying signed TAMP messages and the content collections that carry them.
//!
//! A DoD InstallRoot stream is an RFC 4073 content collection whose members are signed TAMP
//! messages. Three questions settle whether to act on a member, and [`verify_member`] answers all
//! three:
//!
//! 1. Are the bytes internally consistent, signed by a key whose certificate travels with them?
//!    ([`verify_member_signature`])
//! 2. When did that signature demonstrably exist? From the RFC 3161 timestamp in the member's
//!    unsigned attributes, verified before it is believed: the token's own signature, and its
//!    authority's chain to the policy's timestamp anchors.
//! 3. Is the signing key one to trust? Its certificate is chained to the policy's signer anchors
//!    under the policy's extended key usage, as of the time the timestamp established, with the
//!    revocation information the member staples.
//!
//! The anchors come from the caller, never from the stream: a stream's own `Root` message would
//! otherwise let it authorize its own replacement.
//!
//! The signature algorithms are certval's, as the application enables them. DoD streams and their
//! timestamps are RSA-signed, so a verifier of them enables certval's `rsa` feature.

mod error;
mod timestamp;

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use cms::signed_data::{CertificateSet, SignerIdentifier, SignerInfo};
use const_oid::db::rfc5911::ID_MESSAGE_DIGEST;
use const_oid::db::rfc5912::{
    ID_CE_SUBJECT_KEY_IDENTIFIER, ID_SHA_256, ID_SHA_384, ID_SHA_512, RSA_ENCRYPTION,
    SHA_256_WITH_RSA_ENCRYPTION, SHA_384_WITH_RSA_ENCRYPTION, SHA_512_WITH_RSA_ENCRYPTION,
};
use der::asn1::{Any, BitString, ObjectIdentifier};
use der::{Decode, Encode};
use sha2::{Digest, Sha256, Sha384, Sha512};
use x509_cert::anchor::TrustAnchorChoice;
use x509_cert::{ext::pkix::SubjectKeyIdentifier, spki::AlgorithmIdentifierOwned, Certificate};

use certval::{
    check_revocation_local, parse_cert, CertFile, CertSource, CertVector, CertificationPath,
    CertificationPathResults, CertificationPathSettings, ObjectIdentifierSet, PkiEnvironment,
    StapledRevocationData, Stapler, TaSource, TimeOfInterest,
};

use crate::signed::{other_revocation_info_format, RevocationInfo, SignedData};
use crate::ContentCollection;

pub use error::VerifyError;
pub use timestamp::verified_gen_time;

/// `id-ri-ocsp-response` (RFC 5940): the `OtherRevocationInfoFormat` identifier for an OCSP
/// response in a `SignedData`'s `crls` field.
pub const ID_RI_OCSP_RESPONSE: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.16.2");

/// What a member is verified against: where its two chains must terminate and what its signer
/// must be good for.
///
/// Revocation is settled the same way for every policy. The signer's chain uses only what the
/// member staples, as of the timestamp: a response fetched today is about today, and certval
/// refuses one produced after the time of interest. The timestamp authority's chain, validated as
/// of now and stapled for by nothing, has its status fetched.
#[derive(Clone, Copy, Debug)]
pub struct Policy<'a> {
    /// Trust anchors the member's signer must chain to. For DoD InstallRoot, the DoD roots.
    pub signer_anchors: &'a [TrustAnchorChoice],
    /// The extended key usage the member's signer must assert. For DoD InstallRoot,
    /// `id-kp-codeSigning`. Required of the signer only, not across the path: DoD's code-signing
    /// issuers do not all assert it.
    pub signer_eku: ObjectIdentifier,
    /// Trust anchors the timestamp authority must chain to. DoD InstallRoot streams are
    /// timestamped by a commercial authority, so these are not the signer anchors. The authority's
    /// chain must assert `id-kp-timeStamping` across the whole path.
    pub timestamp_anchors: &'a [TrustAnchorChoice],
    /// Whether a member with no timestamp is refused. Without one the signer is validated with
    /// no time of interest, so its validity period is not checked.
    pub require_timestamp: bool,
}

/// One member, verified: who signed it and when, both established rather than assumed.
#[derive(Clone, Debug)]
pub struct VerifiedMember {
    /// The certificate whose key made the signature, from the member's own `certificates`.
    pub signer: Certificate,
    /// `TSTInfo.genTime` from the member's verified timestamp, and the time its signer was
    /// validated at. [`None`] for a member carrying no timestamp, when the policy allows that.
    pub timestamped_at: Option<TimeOfInterest>,
}

/// The revocation information a member staples, as DER, sorted by kind.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StapledRevocation {
    /// OCSP responses, whether bare (as DoD InstallRoot emits them) or wrapped as RFC 5940
    /// `other [1] OtherRevocationInfoFormat` with `id-ri-ocsp-response`.
    pub ocsp_responses: Vec<Vec<u8>>,
    /// Certificate revocation lists.
    pub crls: Vec<Vec<u8>>,
}

impl StapledRevocation {
    /// Whether nothing is stapled.
    pub fn is_empty(&self) -> bool {
        self.ocsp_responses.is_empty() && self.crls.is_empty()
    }
}

/// The revocation information `sd` staples, in either form.
///
/// Conformant entries of other formats than `id-ri-ocsp-response` are skipped: they are not
/// something certval reads.
pub fn stapled_revocation(sd: &SignedData) -> Result<StapledRevocation, VerifyError> {
    let mut stapled = StapledRevocation::default();
    match sd
        .revocation_info()
        .map_err(VerifyError::RevocationInfoMalformed)?
    {
        None => {}
        Some(RevocationInfo::BareOcspResponses(responses)) => {
            for response in responses {
                stapled.ocsp_responses.push(response.to_der()?);
            }
        }
        Some(RevocationInfo::Conformant(entries)) => {
            for entry in entries {
                match other_revocation_info_format(&entry) {
                    Some(other) if other.other_rev_info_format == ID_RI_OCSP_RESPONSE => {
                        stapled.ocsp_responses.push(other.other_rev_info.to_der()?)
                    }
                    Some(other) => log::debug!(
                        "skipping a stapled revocation entry of format {}",
                        other.other_rev_info_format
                    ),
                    None => stapled.crls.push(entry.to_der()?),
                }
            }
        }
    }
    Ok(stapled)
}

/// Verify one member fully: its signature, its timestamp, and its signer's chain to one of the
/// policy's anchors as of the time that timestamp establishes.
///
/// `pe` provides the signature algorithms the signatures are verified with. The chains are built
/// in an environment of their own, holding only the policy's anchors and the certificates the
/// member carries.
pub fn verify_member(
    pe: &PkiEnvironment,
    sd: &SignedData,
    policy: &Policy<'_>,
) -> Result<VerifiedMember, VerifyError> {
    let signer = verify_member_signature(pe, sd)?;
    let stapled = stapled_revocation(sd)?;
    if stapled.is_empty() {
        return Err(VerifyError::NoStapledRevocation);
    }
    let timestamped_at = verified_gen_time(pe, sole_signer_info(sd, "a member")?, policy)?;
    let toi = match timestamped_at {
        Some(toi) => toi,
        None if policy.require_timestamp => return Err(VerifyError::TimestampMissing),
        None => {
            log::warn!(
                "a member carries no RFC 3161 timestamp, so its signer's validity cannot be \
                 checked at the time it signed and is not checked at all"
            );
            TimeOfInterest::disabled()
        }
    };
    chain_to(
        &signer,
        sd.certificates.as_ref(),
        ChainCheck {
            anchors: policy.signer_anchors,
            eku: policy.signer_eku,
            eku_across_path: false,
            toi,
            stapled: &stapled,
            require_revocation: true,
            // Never fetched: this chain is validated as of the timestamp, and a response fetched
            // today is about today. Only what the publisher stapled answers as of when it signed.
            fetch_missing: false,
            what: "the member's signer",
        },
    )?;
    Ok(VerifiedMember {
        signer,
        timestamped_at,
    })
}

/// Verify every member of a content collection, returning what each member established, in the
/// order the collection holds them.
///
/// Every member is tried, and if any fails the error lists each failure.
pub fn verify_collection(
    pe: &PkiEnvironment,
    collection_der: &[u8],
    policy: &Policy<'_>,
) -> Result<Vec<VerifiedMember>, VerifyError> {
    let collection =
        ContentCollection::from_der(collection_der).map_err(VerifyError::NotAContentCollection)?;

    let mut verified = vec![];
    let mut failures = vec![];
    for (index, ci) in collection.0.iter().enumerate() {
        let sd: SignedData = ci
            .content
            .decode_as()
            .map_err(|source| VerifyError::MemberNotSignedData { index, source })?;
        match verify_member(pe, &sd, policy) {
            Ok(member) => verified.push(member),
            Err(e) => failures.push((index, e)),
        }
    }
    if !failures.is_empty() {
        return Err(VerifyError::Members {
            total: collection.0.len(),
            failures,
        });
    }
    Ok(verified)
}

/// The distinct signers of verified members, by leaf RDN, in the order first seen.
pub fn signer_names(members: &[VerifiedMember]) -> Vec<String> {
    let mut names: Vec<String> = vec![];
    for member in members {
        let name = certval::get_leaf_rdn(member.signer.tbs_certificate().subject());
        if !names.contains(&name) {
            names.push(name);
        }
    }
    names
}

/// Verify the signature on one member, returning the certificate that made it.
///
/// Checked: there is exactly one `SignerInfo`; signed attributes are present and their
/// `messageDigest` equals the digest of the encapsulated content under the declared digest
/// algorithm; the signature verifies over the DER-encoded signed attributes, under the key of the
/// signer's certificate taken from the member's own `certificates`. Nothing about the signer is
/// trusted yet: [`verify_member`] is what decides that.
pub fn verify_member_signature(
    pe: &PkiEnvironment,
    sd: &SignedData,
) -> Result<Certificate, VerifyError> {
    verify_signed_data(pe, sd, "a member")
}

/// What one chain check is: where it terminates, what it must be good for, and when.
pub(crate) struct ChainCheck<'a> {
    /// Where the chain must terminate.
    pub anchors: &'a [TrustAnchorChoice],
    /// The extended key usage the signer must be good for.
    pub eku: ObjectIdentifier,
    /// Whether that EKU is required of every certificate in the path, not only the signer.
    pub eku_across_path: bool,
    /// The time to validate as of.
    pub toi: TimeOfInterest,
    /// Revocation information to file against the path, from whatever carried the signature.
    pub stapled: &'a StapledRevocation,
    /// Whether every certificate's revocation status must be determined for the chain to pass.
    pub require_revocation: bool,
    /// Whether certval may fetch what is not stapled, from the URIs the certificates name.
    pub fetch_missing: bool,
    /// Names the subject in an error.
    pub what: &'static str,
}

/// Build and validate a path from `signer` to one of the check's anchors.
///
/// The intermediates come from the `certificates` field of whatever carried the signature. That is
/// sound because the anchor does not: a chain is only as good as what terminates it.
pub(crate) fn chain_to(
    signer: &Certificate,
    carried: Option<&CertificateSet>,
    check: ChainCheck<'_>,
) -> Result<(), VerifyError> {
    let what = check.what;
    let mut cps = CertificationPathSettings::new();
    cps.set_time_of_interest(check.toi);
    let mut ekus = ObjectIdentifierSet::new();
    ekus.insert(check.eku);
    cps.set_extended_key_usage_from_oid_set(ekus);
    cps.set_extended_key_usage_path(check.eku_across_path);
    cps.set_check_revocation_status(check.require_revocation);

    let mut pe = PkiEnvironment::default();
    pe.populate_5280_pki_environment();

    let mut tas = TaSource::new();
    for (i, anchor) in check.anchors.iter().enumerate() {
        tas.push(CertFile {
            filename: format!("anchor {i}"),
            bytes: anchor.to_der()?,
        });
    }
    tas.initialize()
        .map_err(|error| VerifyError::AnchorsDidNotLoad {
            what,
            error: Box::new(error),
        })?;
    pe.add_trust_anchor_source(Box::new(tas));

    let mut cas = CertSource::new();
    for (i, cert) in carried.into_iter().flat_map(|c| c.0.iter()).enumerate() {
        cas.push(CertFile {
            filename: format!("carried certificate {i}"),
            bytes: cert.to_der()?,
        });
    }
    cas.initialize(&cps)
        .map_err(|error| VerifyError::CarriedCertificatesDidNotLoad {
            what,
            error: Box::new(error),
        })?;
    cas.find_all_partial_paths(&pe, &cps);
    pe.add_certificate_source(Box::new(cas));

    let target = parse_cert(&signer.to_der()?, "signer").map_err(|error| {
        VerifyError::CertificateDidNotParse {
            what,
            error: Box::new(error),
        }
    })?;

    let mut paths = vec![];
    pe.get_paths_for_target(&target, &mut paths, 0, cps.get_time_of_interest())
        .map_err(|error| VerifyError::PathBuilding {
            what,
            error: Box::new(error),
        })?;
    if paths.is_empty() {
        return Err(VerifyError::NoPathToAnchor {
            what,
            anchors: check.anchors.len(),
        });
    }

    let crls = StapledRevocationData::new(&check.stapled.crls, &[], check.toi);
    let mut last = None;
    let mut filed = 0;
    for path in paths.iter_mut() {
        let mut results = CertificationPathResults::new();
        if let Err(e) = pe.validate_path(&pe, &cps, path, &mut results) {
            last = Some(Box::new(e));
            continue;
        }
        if !check.require_revocation {
            return Ok(());
        }
        // Stapled onto the path rather than registered with the environment: certval files
        // revocation data per position. OCSP first, by the matcher below, then the CRLs, by
        // certval's own scope test; a position already holding a response keeps it.
        filed = staple_ocsp(path, &check.stapled.ocsp_responses);
        let mut crls = crls.clone();
        crls.staple(path);
        let determined = if check.fetch_missing {
            fetch_and_check(&pe, &cps, path, &mut results)?
        } else {
            check_revocation_local(&pe, &cps, path, &mut results)
        };
        match determined {
            Ok(()) => return Ok(()),
            Err(e) => last = Some(Box::new(e)),
        }
    }
    Err(VerifyError::NoValidPath {
        what,
        paths: paths.len(),
        eku: check.eku,
        last,
        filed,
        stapled: check.stapled.ocsp_responses.len(),
    })
}

/// certval's full revocation ladder, fetching what nothing staples, driven on a current-thread
/// runtime built for the call.
fn fetch_and_check(
    pe: &PkiEnvironment,
    cps: &CertificationPathSettings,
    path: &mut CertificationPath,
    results: &mut CertificationPathResults,
) -> Result<certval::Result<()>, VerifyError> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(VerifyError::Runtime)?;
    Ok(rt.block_on(certval::check_revocation(pe, cps, path, results)))
}

/// File each stapled OCSP response against the certificate on `path` it answers about, returning
/// how many were filed.
///
/// The count is what an error needs: "undetermined with 0 of 2 filed" is a matching problem and
/// "undetermined with 2 of 2 filed" is a stale-data problem.
///
/// The match is by `CertID`, compared against the request certval itself would send, so the
/// notion of identity is certval's.
fn staple_ocsp(path: &mut CertificationPath, stapled: &[Vec<u8>]) -> usize {
    if stapled.is_empty() {
        return 0;
    }
    // The positions certval files revocation data for: the intermediates in order, then the
    // target, each paired with the certificate that issued it.
    let mut wanted: Vec<Option<Vec<u8>>> = vec![];
    for i in 0..path.intermediates.len() + 1 {
        let cert = match path.intermediates.get(i) {
            Some(intermediate) => intermediate.decoded(),
            None => path.target.decoded(),
        };
        let req = match i {
            0 => certval::build_ocsp_request(cert, path.trust_anchor.decoded(), None),
            _ => certval::build_ocsp_request(cert, path.intermediates[i - 1].decoded(), None),
        };
        // A position whose request cannot be built cannot be matched; it stays empty, and
        // revocation checking reports it as undetermined with the rest.
        wanted.push(req.ok().and_then(|der| requested_cert_id(&der)));
    }

    let mut filed = 0;
    for response in stapled {
        for answered in answered_cert_ids(response) {
            for (i, want) in wanted.iter().enumerate() {
                if want.as_deref() == Some(answered.as_slice()) && path.ocsp_responses[i].is_none()
                {
                    path.ocsp_responses[i] = Some(response.clone());
                    filed += 1;
                }
            }
        }
    }
    filed
}

/// The encoded `CertID` out of an OCSP request certval built.
fn requested_cert_id(request: &[u8]) -> Option<Vec<u8>> {
    // Decoded under `Raw`, because `build_ocsp_request` encodes under `Raw`: the RFC 5280 profile
    // constrains serial-number length, and certificates with longer serials are in service.
    let request =
        certval::ocsp::OcspRequest::<x509_cert::certificate::Raw>::from_der(request).ok()?;
    let first = request.tbs_request.request_list.first()?;
    first.req_cert.to_der().ok()
}

/// The encoded `CertID`s an OCSP response answers about.
fn answered_cert_ids(response: &[u8]) -> Vec<Vec<u8>> {
    let Ok(response) = certval::ocsp::OcspResponse::from_der(response) else {
        return vec![];
    };
    let Some(bytes) = response.response_bytes else {
        return vec![];
    };
    let Ok(basic) = certval::ocsp::BasicOcspResponse::from_der(bytes.response.as_bytes()) else {
        return vec![];
    };
    basic
        .tbs_response_data
        .responses
        .iter()
        .filter_map(|single| single.cert_id.to_der().ok())
        .collect()
}

/// The sole `SignerInfo` of a `SignedData`. One with several signers is a shape nobody has
/// published, and guessing which one matters would be worse than refusing.
pub(crate) fn sole_signer_info<'a>(
    sd: &'a SignedData,
    what: &'static str,
) -> Result<&'a SignerInfo, VerifyError> {
    let signers: Vec<&SignerInfo> = sd.signer_infos.0.iter().collect();
    let [signer] = signers[..] else {
        return Err(VerifyError::SignerCount {
            what,
            found: signers.len(),
        });
    };
    Ok(signer)
}

/// [`verify_member_signature`] over any `SignedData`, `what` naming it in errors. Also used for a
/// timestamp token, which needs exactly these checks.
pub(crate) fn verify_signed_data(
    pe: &PkiEnvironment,
    sd: &SignedData,
    what: &'static str,
) -> Result<Certificate, VerifyError> {
    let signer = sole_signer_info(sd, what)?;

    let content = sd
        .encap_content_info
        .econtent
        .as_ref()
        .ok_or(VerifyError::NoContent { what })?;
    // The digest is over the content octets, not the tag and length that wrap them. The whole
    // SHA-2 family, because publishers differ: DISA signs its TAMP messages with SHA-256 and its
    // timestamp authority signs tokens with SHA-384.
    let digest: Vec<u8> = match signer.digest_alg.oid {
        ID_SHA_256 => Sha256::digest(content.value()).to_vec(),
        ID_SHA_384 => Sha384::digest(content.value()).to_vec(),
        ID_SHA_512 => Sha512::digest(content.value()).to_vec(),
        algorithm => return Err(VerifyError::UnsupportedDigest { what, algorithm }),
    };

    let signed_attrs = signer
        .signed_attrs
        .as_ref()
        .ok_or(VerifyError::NoSignedAttributes { what })?;
    check_message_digest(&digest, signer, what)?;

    let certs = sd
        .certificates
        .as_ref()
        .ok_or(VerifyError::NoCertificates { what })?;
    let signer_cert = find_signer(&signer.sid, certs).ok_or_else(|| {
        let named_by = match &signer.sid {
            SignerIdentifier::IssuerAndSerialNumber(isn) => {
                format!("issuer and serial ({}, {})", isn.issuer, isn.serial_number)
            }
            SignerIdentifier::SubjectKeyIdentifier(_) => "subject key identifier".to_string(),
        };
        VerifyError::SignerNotFound {
            what,
            carried: certs.0.len(),
            named_by,
        }
    })?;

    // Signed attributes are signed as a DER SET OF, not with the [0] IMPLICIT tag they carry
    // inside the SignerInfo; `to_der` on SignedAttributes produces the former.
    let enc_signed_attrs = signed_attrs.to_der()?;

    // Some publishers name the bare key algorithm where the signature algorithm belongs (DISA and
    // its timestamp authority both do). Pair it with the digest the SignerInfo declares.
    let sig_alg = if signer.signature_algorithm.oid == RSA_ENCRYPTION {
        let oid = match signer.digest_alg.oid {
            ID_SHA_384 => SHA_384_WITH_RSA_ENCRYPTION,
            ID_SHA_512 => SHA_512_WITH_RSA_ENCRYPTION,
            _ => SHA_256_WITH_RSA_ENCRYPTION,
        };
        AlgorithmIdentifierOwned {
            oid,
            parameters: signer.signature_algorithm.parameters.clone(),
        }
    } else {
        signer.signature_algorithm.clone()
    };

    pe.verify_signature_message(
        pe,
        &enc_signed_attrs,
        &BitString::from_bytes(signer.signature.as_bytes())?,
        &sig_alg,
        signer_cert.tbs_certificate().subject_public_key_info(),
    )
    .map_err(|error| VerifyError::SignatureInvalid {
        what,
        error: Box::new(error),
    })?;

    Ok(signer_cert)
}

/// Confirm the `messageDigest` signed attribute equals the digest of the content.
fn check_message_digest(
    digest: &[u8],
    signer: &SignerInfo,
    what: &'static str,
) -> Result<(), VerifyError> {
    let stated = signer
        .signed_attrs
        .as_ref()
        .and_then(|attrs| attrs.iter().find(|a| a.oid == ID_MESSAGE_DIGEST))
        .and_then(|attr| attr.values.get(0))
        .and_then(|value: &Any| value.decode_as::<der::asn1::OctetString>().ok())
        .ok_or(VerifyError::NoMessageDigest { what })?;
    if stated.as_bytes() != digest {
        return Err(VerifyError::MessageDigestMismatch { what });
    }
    Ok(())
}

/// The value of a certificate's `subjectKeyIdentifier` extension, if it carries one.
fn skid_of(cert: &Certificate) -> Option<Vec<u8>> {
    let tbs = cert.tbs_certificate();
    let exts = tbs.extensions();
    let exts = exts.as_ref()?;
    let ext = exts
        .iter()
        .find(|e| e.extn_id == ID_CE_SUBJECT_KEY_IDENTIFIER)?;
    let skid = SubjectKeyIdentifier::from_der(ext.extn_value.as_bytes()).ok()?;
    Some(skid.0.as_bytes().to_vec())
}

/// Find the signer's certificate among those carried. A subject key identifier is compared with
/// the certificate's own extension, not a recomputed digest: a `SignerInfo` names the value the
/// issuer published.
fn find_signer(sid: &SignerIdentifier, certs: &CertificateSet) -> Option<Certificate> {
    certs.0.iter().find_map(|c| {
        let cms::cert::CertificateChoices::Certificate(cert) = c else {
            return None;
        };
        let matches = match sid {
            SignerIdentifier::IssuerAndSerialNumber(isn) => {
                isn.issuer == *cert.tbs_certificate().issuer()
                    && isn.serial_number == *cert.tbs_certificate().serial_number()
            }
            SignerIdentifier::SubjectKeyIdentifier(skid) => {
                skid_of(cert).is_some_and(|published| published == skid.0.as_bytes())
            }
        };
        matches.then(|| cert.clone())
    })
}

#[cfg(test)]
mod tests {
    //! Why the time of interest is the timestamp's and not the machine's. These reach `chain_to`
    //! directly to run the same checks at a time `verify_member` would never choose, which is the
    //! only way to show the choice does anything. They skip without the fetched fixtures.

    use super::*;
    use const_oid::db::rfc5912::ID_KP_CODE_SIGNING;

    const DOD_ROOTS: &[&[u8]] = &[
        include_bytes!("../tests/anchors/DoD_Root_CA_3.der"),
        include_bytes!("../tests/anchors/DoD_Root_CA_4.der"),
        include_bytes!("../tests/anchors/DoD_Root_CA_5.der"),
        include_bytes!("../tests/anchors/DoD_Root_CA_6.der"),
    ];
    const TIMESTAMP_ROOTS: &[&[u8]] = &[include_bytes!(
        "../tests/anchors/Sectigo_Public_Time_Stamping_Root_R46.der"
    )];

    /// Certificates as trust anchors.
    fn anchors(ders: &[&[u8]]) -> Vec<TrustAnchorChoice> {
        ders.iter()
            .map(|der| TrustAnchorChoice::Certificate(Certificate::from_der(der).unwrap()))
            .collect()
    }

    fn dod_roots() -> &'static [TrustAnchorChoice] {
        static ROOTS: std::sync::OnceLock<Vec<TrustAnchorChoice>> = std::sync::OnceLock::new();
        ROOTS.get_or_init(|| anchors(DOD_ROOTS))
    }

    fn timestamp_roots() -> &'static [TrustAnchorChoice] {
        static ROOTS: std::sync::OnceLock<Vec<TrustAnchorChoice>> = std::sync::OnceLock::new();
        ROOTS.get_or_init(|| anchors(TIMESTAMP_ROOTS))
    }

    fn policy() -> Policy<'static> {
        Policy {
            signer_anchors: dod_roots(),
            signer_eku: ID_KP_CODE_SIGNING,
            timestamp_anchors: timestamp_roots(),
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
        let mut pe = PkiEnvironment::default();
        pe.populate_5280_pki_environment();
        let collection = ContentCollection::from_der(&bytes).expect("a content collection");
        let sd: SignedData = collection.0[0]
            .content
            .decode_as()
            .expect("member 0 is a SignedData");
        let signer = verify_member_signature(&pe, &sd).expect("member 0's signature verifies");
        Some((pe, sd, signer))
    }

    fn signer_check<'a>(stapled: &'a StapledRevocation, toi: TimeOfInterest) -> ChainCheck<'a> {
        ChainCheck {
            anchors: dod_roots(),
            eku: ID_KP_CODE_SIGNING,
            eku_across_path: false,
            toi,
            stapled,
            require_revocation: true,
            fetch_missing: false,
            what: "the member's signer",
        }
    }

    /// Validating as of now fails, because the stapled responses went stale long ago; validating
    /// as of the verified timestamp succeeds on the same data. The filed count is asserted too:
    /// "2 of 2 filed" is stale data, while "0 of 2 filed" would be a `CertID` matcher that had
    /// stopped matching, the same failure for a different reason.
    #[test]
    fn a_current_time_of_interest_fails_on_stale_stapled_revocation() {
        let Some((pe, sd, signer)) = signed_member() else {
            return;
        };
        let stapled = stapled_revocation(&sd).expect("JITC.ir4 staples revocation information");
        assert_eq!(
            2,
            stapled.ocsp_responses.len(),
            "a response for each position in the signer's chain"
        );

        verify_member(&pe, &sd, &policy()).expect("the member verifies as of its own timestamp");

        let err = chain_to(
            &signer,
            sd.certificates.as_ref(),
            signer_check(&stapled, TimeOfInterest::now()),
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
        let timestamp =
            verified_gen_time(&pe, sole_signer_info(&sd, "a member").unwrap(), &policy())
                .expect("the timestamp verifies")
                .expect("JITC.ir4 is timestamped");

        let nothing = StapledRevocation::default();
        let err = chain_to(
            &signer,
            sd.certificates.as_ref(),
            signer_check(&nothing, timestamp),
        )
        .expect_err("without revocation data no status can be determined")
        .to_string();
        assert!(
            err.contains("RevocationStatusNotDetermined") && err.contains("0 of 0"),
            "expected an undetermined status with nothing filed, got: {err}"
        );
    }
}
