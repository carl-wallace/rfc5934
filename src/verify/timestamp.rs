//! The RFC 3161 timestamp on a signed TAMP message, verified.
//!
//! A DoD InstallRoot member states no date of its own: its `SignerInfo` carries `contentType` and
//! `messageDigest` and nothing else. What it does carry, in its unsigned attributes, is an
//! `id-aa-timeStampToken` whose `TSTInfo.genTime` is a timestamp authority's statement that the
//! member's signature existed at that moment. That answers two questions at once: when the member
//! was published, and what time to validate its signer at.
//!
//! Both answers depend on the token being verified. The token sits outside the member's signature
//! (it is made after that signature exists), so anyone handing over a stream can rewrite it. Taking
//! `genTime` on faith and validating the signer at it would be worse than not checking validity at
//! all: the holder of an expired or compromised signing key could name the time that makes their
//! key valid again.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use cms::content_info::ContentInfo;
use cms::signed_data::SignerInfo;
use const_oid::db::rfc3161::ID_AA_TIME_STAMP_TOKEN;
use const_oid::db::rfc5280::ID_KP_TIME_STAMPING;
use const_oid::db::rfc5912::ID_SHA_256;
use der::asn1::{Any, BitString, GeneralizedTime, Int, ObjectIdentifier, OctetString};
use der::{Decode, Sequence};
use sha2::{Digest, Sha256};
use spki::AlgorithmIdentifierOwned;
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::Extensions;

use certval::{PkiEnvironment, TimeOfInterest};

use super::{chain_to, verify_signed_data, ChainCheck, Policy, StapledRevocation, VerifyError};
use crate::signed::SignedData;

/// Allowance for clock skew between the timestamp authority and this host, when affirming that a
/// token does not claim a time in the future.
const MAX_CLOCK_SKEW_SECS: u64 = 300;

/// What a member's timestamp says, once it has been verified.
///
/// [`None`] where the member carries no `id-aa-timeStampToken` at all; whether that is acceptable
/// is the caller's policy. A token that is present and does not verify is an error.
///
/// Verified: the token's `messageImprint` is the SHA-256 digest of `si`'s signature; `genTime` is
/// not in the future (beyond five minutes of clock skew); the token's own signature verifies; and its
/// authority chains to the policy's timestamp anchors with `id-kp-timeStamping` across the path,
/// as of now, with its revocation status fetched. Now and not `genTime`: `genTime` is what the token asserts, so validating the
/// authority as of its own assertion would assume what is to be shown.
pub fn verified_gen_time(
    pe: &PkiEnvironment,
    si: &SignerInfo,
    policy: &Policy<'_>,
) -> Result<Option<TimeOfInterest>, VerifyError> {
    let Some(value) = token_attribute(si) else {
        return Ok(None);
    };
    let token = token_signed_data(&value)?;
    let tst = TstInfo::from_token(&token)?;

    // 1. The token is about this signature. Otherwise it is a valid timestamp over something else
    //    and could be lifted from any other signed object.
    let imprint = &tst.message_imprint;
    if imprint.hash_algorithm.oid != ID_SHA_256 {
        return Err(VerifyError::TimestampImprintAlgorithm(
            imprint.hash_algorithm.oid,
        ));
    }
    let signature_digest = Sha256::digest(si.signature.as_bytes());
    if imprint.hashed_message.as_bytes() != signature_digest.as_slice() {
        return Err(VerifyError::TimestampImprintMismatch);
    }

    // 2. A genuine timestamp is in the past. Rejecting a future one stops a forger post-dating a
    //    signature into a window where a compromised key was still valid. An unreadable clock
    //    fails closed: `now` of 0 makes every genTime a future one.
    let gen_time = TimeOfInterest(tst.gen_time.to_date_time());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    if gen_time.as_unix_secs() > now + MAX_CLOCK_SKEW_SECS {
        return Err(VerifyError::TimestampInFuture(gen_time));
    }

    // 3. The token was signed by the authority it names, and 4. that authority is one to trust.
    let tsa = verify_signed_data(pe, &token, "the timestamp token")?;
    let nothing_stapled = StapledRevocation::default();
    chain_to(
        &tsa,
        token.certificates.as_ref(),
        ChainCheck {
            anchors: policy.timestamp_anchors,
            eku: ID_KP_TIME_STAMPING,
            // Required across the whole path: an intermediate that omits timeStamping narrows
            // what its subordinates may do, as RFC 5280 intends.
            eku_across_path: true,
            toi: TimeOfInterest::now(),
            // Nothing travels with a token for its own chain: what a stream staples is about the
            // member's signing chain. So this is the chain a responder is asked about.
            stapled: &nothing_stapled,
            require_revocation: true,
            fetch_missing: true,
            what: "the timestamp authority",
        },
    )?;

    Ok(Some(gen_time))
}

/// The `id-aa-timeStampToken` attribute value, from whichever attribute set carries it.
///
/// The unsigned set is where RFC 3161 puts it, and where DoD does. The signed set is read too: a
/// token there cannot cover the signature, but its imprint is checked either way, so a misfiled
/// one fails on its own terms.
fn token_attribute(si: &SignerInfo) -> Option<Any> {
    si.unsigned_attrs
        .iter()
        .flat_map(|a| a.iter())
        .chain(si.signed_attrs.iter().flat_map(|a| a.iter()))
        .filter(|attr| attr.oid == ID_AA_TIME_STAMP_TOKEN)
        .find_map(|attr| attr.values.get(0).cloned())
}

/// The `SignedData` of a timestamp token, from either shape the attribute is found in.
///
/// RFC 3161 defines the attribute value as a `TimeStampToken`, a `ContentInfo` wrapping the
/// `SignedData`. DoD stores the whole `TimeStampResp` instead (the `PKIStatusInfo` followed by
/// that token). Both are accepted, the defined one first. A response whose status is neither
/// granted nor granted with modifications is refused, token or not.
fn token_signed_data(value: &Any) -> Result<SignedData, VerifyError> {
    let malformed = |why: String| VerifyError::TimestampMalformed(why);
    let token = match value.decode_as::<ContentInfo>() {
        Ok(token) => token,
        Err(_) => {
            let response = value.decode_as::<TimeStampResp>().map_err(|e| {
                malformed(format!(
                    "the timeStampToken attribute is neither a TimeStampToken nor a \
                     TimeStampResp: {e}"
                ))
            })?;
            if response.status.status > 1 {
                return Err(malformed(format!(
                    "the TimeStampResp's status is {}, not granted",
                    response.status.status
                )));
            }
            response.time_stamp_token.ok_or_else(|| {
                malformed("the TimeStampResp carries no timeStampToken".to_string())
            })?
        }
    };
    token
        .content
        .decode_as::<SignedData>()
        .map_err(|e| malformed(format!("the timestamp token is not a SignedData: {e}")))
}

/// RFC 3161 `TimeStampResp`: what DoD stores in place of the bare token.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
struct TimeStampResp {
    status: PkiStatusInfo,
    #[asn1(optional = "true")]
    time_stamp_token: Option<ContentInfo>,
}

/// RFC 4210 `PKIStatusInfo`, as RFC 3161 uses it. `status` 0 is granted and 1 granted with
/// modifications; the rest refuse.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
#[allow(dead_code, reason = "decoded so the whole structure is checked")]
struct PkiStatusInfo {
    status: u8,
    #[asn1(optional = "true")]
    status_string: Option<Vec<String>>,
    #[asn1(optional = "true")]
    fail_info: Option<BitString>,
}

/// RFC 3161 `TSTInfo`.
///
/// Every field is decoded, so a token whose content is malformed after `genTime` is refused too;
/// only `messageImprint` and `genTime` are used. `genTime` is der's `GeneralizedTime`, so one with
/// fractional seconds, which RFC 3161 permits, is refused rather than read imprecisely.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
#[allow(dead_code, reason = "decoded so the whole structure is checked")]
struct TstInfo {
    version: u8,
    policy: ObjectIdentifier,
    message_imprint: MessageImprint,
    serial_number: Int,
    gen_time: GeneralizedTime,
    #[asn1(optional = "true")]
    accuracy: Option<Accuracy>,
    #[asn1(default = "Default::default")]
    ordering: bool,
    #[asn1(optional = "true")]
    nonce: Option<Int>,
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT", optional = "true")]
    tsa: Option<GeneralName>,
    #[asn1(context_specific = "1", tag_mode = "IMPLICIT", optional = "true")]
    extensions: Option<Extensions>,
}

/// RFC 3161 `MessageImprint`: the digest the token covers, and its algorithm.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
struct MessageImprint {
    hash_algorithm: AlgorithmIdentifierOwned,
    hashed_message: OctetString,
}

/// RFC 3161 `Accuracy`.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
#[allow(dead_code, reason = "decoded so the whole structure is checked")]
struct Accuracy {
    #[asn1(optional = "true")]
    seconds: Option<u64>,
    #[asn1(context_specific = "0", tag_mode = "IMPLICIT", optional = "true")]
    millis: Option<u16>,
    #[asn1(context_specific = "1", tag_mode = "IMPLICIT", optional = "true")]
    micros: Option<u16>,
}

impl TstInfo {
    /// The `TSTInfo` a timestamp token encapsulates.
    fn from_token(token: &SignedData) -> Result<TstInfo, VerifyError> {
        let econtent = token.encap_content_info.econtent.as_ref().ok_or_else(|| {
            VerifyError::TimestampMalformed(
                "the timestamp token does not contain an encapsulated TSTInfo".to_string(),
            )
        })?;
        TstInfo::from_der(econtent.value()).map_err(|e| {
            VerifyError::TimestampMalformed(format!("the TSTInfo does not decode: {e}"))
        })
    }
}
