//! Verifying signed TAMP messages and the content collections that carry them.
//!
//! An InstallRoot stream is an RFC 4073 content collection whose members are signed TAMP
//! messages. Three questions settle whether to act on a message, and [`verify_message`] answers
//! all three; [`verify_stream`] asks them of every message in a stream:
//!
//! 1. Are the bytes internally consistent, signed by a key whose certificate travels with them?
//!    ([`verify_message_signature`])
//! 2. When did that signature demonstrably exist? From the RFC 3161 timestamp in the message's
//!    unsigned attributes, verified by certval-tsp before it is believed: the token's own
//!    signature, and its authority's chain to the timestamp environment's anchors, with the
//!    authority's current revocation status.
//! 3. Is the signing key one to trust? Its certificate is chained to the signer environment's
//!    anchors under the signer settings, as of the time the timestamp established, with the
//!    revocation information the message staples.
//!
//! Both chains are built in environments the caller populates, gathered in an
//! [`InstallRootEnvironment`]: the trust anchors, the signature verifiers and anything else certval
//! consults come from there, never from the stream. A stream's own `Root` message would otherwise
//! let it authorize its own replacement. DoD streams and their timestamps are RSA-signed, so the
//! environments that verify them need RSA, e.g. certval's `rsa` feature and
//! `populate_5280_pki_environment`.

mod error;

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
use x509_cert::{ext::pkix::SubjectKeyIdentifier, spki::AlgorithmIdentifierOwned, Certificate};

use certval::{
    check_revocation_local, parse_cert, CertFile, CertSource, CertVector, CertificateFetcher,
    CertificateSource, CertificationPath, CertificationPathResults, CertificationPathSettings,
    PkiEnvironment, StapledRevocationData, Stapler, TimeOfInterest,
};
use certval_cms::CmsEnvironment;

use crate::signed::{other_revocation_info_format, RevocationInfo, SignedData};
use crate::ContentCollection;

pub use error::VerifyError;

/// `id-ri-ocsp-response` (RFC 5940): the `OtherRevocationInfoFormat` identifier for an OCSP
/// response in a `SignedData`'s `crls` field.
pub const ID_RI_OCSP_RESPONSE: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.16.2");

/// What InstallRoot streams are verified against, set up once and used for every stream.
///
/// The signer's chain is validated in `signer`, under `signer_settings`, as of the time the
/// message's timestamp establishes, using only the revocation information the message staples: a
/// response fetched today is about today, and certval refuses one produced after the time of
/// interest. The timestamp is verified by certval-tsp in `timestamps`, under
/// `timestamp_settings`, with the authority validated as of their time of interest (now, unless
/// set) and its revocation status fetched, since a stream staples nothing for it.
pub struct InstallRootEnvironment {
    /// The signer's environment: the trust anchors the message's signer must chain to (for DoD
    /// InstallRoot, the DoD roots) and the signature verifiers for the message and its chain. Not
    /// changed by verification: the message's certificates are held apart from it.
    pub signer: PkiEnvironment,
    /// The settings the signer's chain is validated under, such as the extended key usage it must
    /// assert (for DoD InstallRoot, `id-kp-codeSigning` with `set_extended_key_usage_path(false)`,
    /// since DoD's code-signing issuers do not all assert it). The time of interest is replaced by
    /// the message's timestamp, and revocation checking is always on.
    pub signer_settings: CertificationPathSettings,
    /// The timestamp authority's environment: its trust anchors (for DoD InstallRoot, a commercial
    /// authority's root) and signature verifiers. Verification adds the certificates tokens carry,
    /// and those its fetcher retrieves, to its certificate source.
    pub timestamps: CmsEnvironment,
    /// The settings the timestamp authority's chain is validated under; see
    /// `certval_tsp::verify_signer_timestamp`.
    pub timestamp_settings: CertificationPathSettings,
    /// Whether a message with no timestamp is refused. Without one the signer is validated with
    /// no time of interest, so its validity period is not checked.
    pub require_timestamp: bool,
}

/// One message, verified: who signed it and when, both established rather than assumed.
#[derive(Clone, Debug)]
pub struct VerifiedMessage {
    /// The certificate whose key made the signature, from the message's own `certificates`.
    pub signer: Certificate,
    /// `TSTInfo.genTime` from the message's verified timestamp, and the time its signer was
    /// validated at. [`None`] for a message carrying no timestamp, when the environment allows that.
    pub timestamped_at: Option<TimeOfInterest>,
}

/// The revocation information a message staples, as DER, sorted by kind.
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

/// Verify one signed TAMP message fully: its signature, its timestamp, and its signer's chain to one
/// of the signer environment's trust anchors as of the time that timestamp establishes.
///
/// `fetcher` retrieves the timestamp authority's intermediates when a token does not carry them
/// (certval's `NoFetcher` retrieves nothing).
pub async fn verify_message<F: CertificateFetcher>(
    env: &mut InstallRootEnvironment,
    sd: &SignedData,
    fetcher: &mut F,
) -> Result<VerifiedMessage, VerifyError> {
    let signer = verify_message_signature(&env.signer, sd)?;
    let stapled = stapled_revocation(sd)?;
    if stapled.is_empty() {
        return Err(VerifyError::NoStapledRevocation);
    }
    let timestamp = certval_tsp::verify_signer_timestamp(
        &mut env.timestamps,
        &env.timestamp_settings,
        sole_signer_info(sd, "the message")?,
        None,
        fetcher,
    )
    .await
    .map_err(VerifyError::Timestamp)?;
    let timestamped_at = timestamp.map(|t| TimeOfInterest(t.gen_time.to_date_time()));
    let toi = match timestamped_at {
        Some(toi) => toi,
        None if env.require_timestamp => return Err(VerifyError::TimestampMissing),
        None => {
            log::warn!(
                "a message carries no RFC 3161 timestamp, so its signer's validity cannot be \
                 checked at the time it signed and is not checked at all"
            );
            TimeOfInterest::disabled()
        }
    };
    chain_to(
        &env.signer,
        &env.signer_settings,
        &signer,
        sd.certificates.as_ref(),
        toi,
        &stapled,
    )?;
    Ok(VerifiedMessage {
        signer,
        timestamped_at,
    })
}

/// Verify every message of a stream (an RFC 4073 content collection), returning what each
/// established, in the order the stream holds them.
///
/// Every message is tried, and if any fails the error lists each failure by position.
pub async fn verify_stream<F: CertificateFetcher>(
    env: &mut InstallRootEnvironment,
    collection_der: &[u8],
    fetcher: &mut F,
) -> Result<Vec<VerifiedMessage>, VerifyError> {
    let collection =
        ContentCollection::from_der(collection_der).map_err(VerifyError::NotAContentCollection)?;

    let mut verified = vec![];
    let mut failures = vec![];
    for (index, ci) in collection.0.iter().enumerate() {
        let sd: SignedData = ci
            .content
            .decode_as()
            .map_err(|source| VerifyError::MessageNotSignedData { index, source })?;
        match verify_message(env, &sd, fetcher).await {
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
pub fn signer_names(members: &[VerifiedMessage]) -> Vec<String> {
    let mut names: Vec<String> = vec![];
    for member in members {
        let name = certval::get_leaf_rdn(member.signer.tbs_certificate().subject());
        if !names.contains(&name) {
            names.push(name);
        }
    }
    names
}

/// Verify the signature on one message, returning the certificate that made it.
///
/// Checked: there is exactly one `SignerInfo`; signed attributes are present and their
/// `messageDigest` equals the digest of the encapsulated content under the declared digest
/// algorithm; the signature verifies over the DER-encoded signed attributes, under the key of the
/// signer's certificate taken from the message's own `certificates`. Nothing about the signer is
/// trusted yet: [`verify_message`] is what decides that.
pub fn verify_message_signature(
    pe: &PkiEnvironment,
    sd: &SignedData,
) -> Result<Certificate, VerifyError> {
    verify_signed_data(pe, sd, "the message")
}

/// The message's signer, as it is named in errors.
const SIGNER: &str = "the message's signer";

/// Build and validate a path from `signer` to one of `pe`'s trust anchors, with `pe`'s signature
/// verifiers, under `settings` as of `toi`, settling revocation from `stapled` alone.
///
/// The intermediates come from the `certificates` field of the message, held in a certificate
/// source of this call's own, so `pe` is not changed. That is sound because the anchor does not
/// come from the message: a chain is only as good as what terminates it.
pub(crate) fn chain_to(
    pe: &PkiEnvironment,
    settings: &CertificationPathSettings,
    signer: &Certificate,
    carried: Option<&CertificateSet>,
    toi: TimeOfInterest,
    stapled: &StapledRevocation,
) -> Result<(), VerifyError> {
    let what = SIGNER;
    let mut cps = settings.clone();
    cps.set_time_of_interest(toi);
    cps.set_check_revocation_status(true);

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
    cas.find_all_partial_paths(pe, &cps);

    let target = parse_cert(&signer.to_der()?, "signer").map_err(|error| {
        VerifyError::CertificateDidNotParse {
            what,
            error: Box::new(error),
        }
    })?;

    let mut paths = vec![];
    cas.get_paths_for_target(pe, &target, &mut paths, 0, cps.get_time_of_interest())
        .map_err(|error| VerifyError::PathBuilding {
            what,
            error: Box::new(error),
        })?;
    if paths.is_empty() {
        return Err(VerifyError::NoPathToAnchor {
            what,
            anchors: pe.get_trust_anchors().len(),
        });
    }

    let crls = StapledRevocationData::new(&stapled.crls, &[], toi);
    let mut last = None;
    let mut filed = 0;
    for path in paths.iter_mut() {
        let mut results = CertificationPathResults::new();
        if let Err(e) = pe.validate_path(pe, &cps, path, &mut results) {
            last = Some(Box::new(e));
            continue;
        }
        // Stapled onto the path rather than registered with the environment: certval files
        // revocation data per position. OCSP first, by the matcher below, then the CRLs, by
        // certval's own scope test; a position already holding a response keeps it. Never
        // fetched: this chain is validated as of the timestamp, and a response fetched today is
        // about today. Only what the publisher stapled answers as of when it signed.
        filed = staple_ocsp(path, &stapled.ocsp_responses);
        let mut crls = crls.clone();
        crls.staple(path);
        match check_revocation_local(pe, &cps, path, &mut results) {
            Ok(()) => return Ok(()),
            Err(e) => last = Some(Box::new(e)),
        }
    }
    Err(VerifyError::NoValidPath {
        what,
        paths: paths.len(),
        last,
        filed,
        stapled: stapled.ocsp_responses.len(),
    })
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

/// [`verify_message_signature`], with `what` naming the message in errors.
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

// The unit tests live under tests/ so this file stays free of them; they need `chain_to`, which is
// private, so they are compiled into this module rather than as an integration test.
#[cfg(test)]
#[path = "../tests/unit/verify.rs"]
mod tests;
