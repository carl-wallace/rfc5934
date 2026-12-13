//! What can go wrong verifying a signed TAMP message.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use const_oid::ObjectIdentifier;

/// Why a member, or a whole content collection, failed verification.
///
/// `what` fields name the object a check was applied to ("a content collection member", "the
/// timestamp token", "the member's signer", "the timestamp authority"), because the same checks run
/// on more than one object and an error that does not say which is of little use.
#[derive(Debug)]
#[non_exhaustive]
pub enum VerifyError {
    /// The bytes are not an RFC 4073 content collection.
    NotAContentCollection(der::Error),
    /// A content collection member is not a `SignedData`.
    MemberNotSignedData {
        /// The member's position in the collection.
        index: usize,
        /// Why it did not decode.
        source: der::Error,
    },
    /// Some members of a content collection failed; the rest verified.
    Members {
        /// How many members the collection has.
        total: usize,
        /// Each failing member's position and error.
        failures: Vec<(usize, VerifyError)>,
    },
    /// Something did not encode or decode where nothing more specific applies.
    Der(der::Error),
    /// A `SignedData` has other than exactly one `SignerInfo`.
    SignerCount {
        /// The object checked.
        what: &'static str,
        /// How many `SignerInfo`s it has.
        found: usize,
    },
    /// A `SignedData` encapsulates no content.
    NoContent {
        /// The object checked.
        what: &'static str,
    },
    /// The `SignerInfo` names a digest algorithm other than SHA-256, SHA-384 or SHA-512.
    UnsupportedDigest {
        /// The object checked.
        what: &'static str,
        /// The digest algorithm named.
        algorithm: ObjectIdentifier,
    },
    /// The `SignerInfo` has no signed attributes.
    NoSignedAttributes {
        /// The object checked.
        what: &'static str,
    },
    /// The signed attributes carry no `messageDigest`, or an unreadable one.
    NoMessageDigest {
        /// The object checked.
        what: &'static str,
    },
    /// The `messageDigest` attribute is not the digest of the encapsulated content.
    MessageDigestMismatch {
        /// The object checked.
        what: &'static str,
    },
    /// The `SignedData` carries no certificates, so its signer cannot be found.
    NoCertificates {
        /// The object checked.
        what: &'static str,
    },
    /// The signer's certificate is not among those carried.
    SignerNotFound {
        /// The object checked.
        what: &'static str,
        /// How many certificates were carried.
        carried: usize,
        /// How the `SignerInfo` names its signer.
        named_by: String,
    },
    /// The signature does not verify.
    SignatureInvalid {
        /// The object checked.
        what: &'static str,
        /// What certval reported.
        error: Box<certval::Error>,
    },
    /// The `crls` field is neither conformant nor bare OCSP responses.
    RevocationInfoMalformed(der::Error),
    /// The member staples no revocation information, so its signer's status cannot be settled as
    /// of the time it signed.
    NoStapledRevocation,
    /// The timestamp attribute is present but does not hold a readable token.
    TimestampMalformed(String),
    /// The timestamp's `messageImprint` uses an algorithm other than SHA-256.
    TimestampImprintAlgorithm(ObjectIdentifier),
    /// The timestamp's `messageImprint` is not the digest of this member's signature.
    TimestampImprintMismatch,
    /// The timestamp claims a time later than now plus the allowed clock skew.
    TimestampInFuture(certval::TimeOfInterest),
    /// The member carries no timestamp, and the policy requires one.
    TimestampMissing,
    /// The anchors in the policy did not load.
    AnchorsDidNotLoad {
        /// The chain they were for.
        what: &'static str,
        /// What certval reported.
        error: Box<certval::Error>,
    },
    /// The certificates carried alongside a signature did not load.
    CarriedCertificatesDidNotLoad {
        /// The chain they were for.
        what: &'static str,
        /// What certval reported.
        error: Box<certval::Error>,
    },
    /// A signer's certificate did not parse for path building.
    CertificateDidNotParse {
        /// The certificate's role.
        what: &'static str,
        /// What certval reported.
        error: Box<certval::Error>,
    },
    /// Path building failed outright.
    PathBuilding {
        /// The chain being built.
        what: &'static str,
        /// What certval reported.
        error: Box<certval::Error>,
    },
    /// No path leads from the signer to any of the anchors.
    NoPathToAnchor {
        /// The chain being built.
        what: &'static str,
        /// How many anchors the policy supplied.
        anchors: usize,
    },
    /// Paths were built, but none validated for the required extended key usage with a determined
    /// revocation status.
    NoValidPath {
        /// The chain being built.
        what: &'static str,
        /// How many paths were tried.
        paths: usize,
        /// The extended key usage required.
        eku: ObjectIdentifier,
        /// The last path's failure, if one was recorded.
        last: Option<Box<certval::Error>>,
        /// How many stapled revocation entries were filed against the last path.
        filed: usize,
        /// How many stapled revocation entries there were to file.
        stapled: usize,
    },
    /// A runtime for certval's asynchronous revocation checking could not be started.
    Runtime(std::io::Error),
}

impl VerifyError {
    /// The certval error behind a path, signature or loading failure, if there is one. Use it to
    /// tell a revoked or expired signer from other failures.
    pub fn certval_error(&self) -> Option<&certval::Error> {
        match self {
            VerifyError::SignatureInvalid { error, .. }
            | VerifyError::AnchorsDidNotLoad { error, .. }
            | VerifyError::CarriedCertificatesDidNotLoad { error, .. }
            | VerifyError::CertificateDidNotParse { error, .. }
            | VerifyError::PathBuilding { error, .. } => Some(error),
            VerifyError::NoValidPath { last, .. } => last.as_deref(),
            _ => None,
        }
    }
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VerifyError::NotAContentCollection(e) => {
                write!(f, "the stream is not an RFC 4073 content collection: {e}")
            }
            VerifyError::MemberNotSignedData { index, source } => {
                write!(f, "member {index} is not a SignedData: {source}")
            }
            VerifyError::Members { total, failures } => {
                write!(
                    f,
                    "{} of {total} members failed verification: ",
                    failures.len()
                )?;
                for (n, (index, e)) in failures.iter().enumerate() {
                    if n > 0 {
                        write!(f, "; ")?;
                    }
                    write!(f, "member {index}: {e}")?;
                }
                Ok(())
            }
            VerifyError::Der(e) => write!(f, "an encoding error: {e}"),
            VerifyError::SignerCount { what, found } => {
                write!(f, "{what}: expected exactly one SignerInfo, found {found}")
            }
            VerifyError::NoContent { what } => {
                write!(f, "{what} carries no encapsulated content to sign")
            }
            VerifyError::UnsupportedDigest { what, algorithm } => write!(
                f,
                "unsupported digest algorithm {algorithm} on {what}; SHA-256, SHA-384 and SHA-512 \
                 are implemented"
            ),
            VerifyError::NoSignedAttributes { what } => {
                write!(f, "{what} has no signed attributes")
            }
            VerifyError::NoMessageDigest { what } => {
                write!(
                    f,
                    "{what}'s signed attributes carry no readable messageDigest"
                )
            }
            VerifyError::MessageDigestMismatch { what } => write!(
                f,
                "{what}'s messageDigest attribute does not match the encapsulated content, so the \
                 signature does not cover the content it accompanies"
            ),
            VerifyError::NoCertificates { what } => {
                write!(
                    f,
                    "{what} carries no certificates, so its signer is unknown"
                )
            }
            VerifyError::SignerNotFound {
                what,
                carried,
                named_by,
            } => write!(
                f,
                "the certificate of {what}'s signer is not among the {carried} carried with it; it \
                 is named by {named_by}"
            ),
            VerifyError::SignatureInvalid { what, error } => {
                write!(f, "the signature on {what} does not verify: {error:?}")
            }
            VerifyError::RevocationInfoMalformed(e) => {
                write!(f, "a member's revocation information does not decode: {e}")
            }
            VerifyError::NoStapledRevocation => write!(
                f,
                "a member staples no revocation information, so its signer's revocation status \
                 cannot be determined as of when it signed"
            ),
            VerifyError::TimestampMalformed(why) => write!(f, "the timestamp is unreadable: {why}"),
            VerifyError::TimestampImprintAlgorithm(oid) => write!(
                f,
                "the timestamp's messageImprint uses {oid}; only SHA-256 is implemented"
            ),
            VerifyError::TimestampImprintMismatch => write!(
                f,
                "the timestamp's messageImprint is not the digest of this member's signature, so \
                 it attests to some other signature"
            ),
            VerifyError::TimestampInFuture(t) => write!(
                f,
                "the timestamp claims {t}, which is in the future; refusing to use it"
            ),
            VerifyError::TimestampMissing => write!(
                f,
                "a member carries no RFC 3161 timestamp, and the policy requires one"
            ),
            VerifyError::AnchorsDidNotLoad { what, error } => {
                write!(f, "the anchors for {what} did not load: {error:?}")
            }
            VerifyError::CarriedCertificatesDidNotLoad { what, error } => write!(
                f,
                "the certificates carried alongside {what}'s signature did not load: {error:?}"
            ),
            VerifyError::CertificateDidNotParse { what, error } => {
                write!(f, "{what}'s certificate does not parse: {error:?}")
            }
            VerifyError::PathBuilding { what, error } => {
                write!(f, "building a path for {what} failed: {error:?}")
            }
            VerifyError::NoPathToAnchor { what, anchors } => {
                write!(f, "{what} chains to none of the {anchors} anchors")
            }
            VerifyError::NoValidPath {
                what,
                paths,
                eku,
                last,
                filed,
                stapled,
            } => {
                write!(
                    f,
                    "{what} builds {paths} path(s) to an anchor but none is good for {eku}: "
                )?;
                match last {
                    Some(e) => write!(f, "{e:?}")?,
                    None => write!(f, "no reason recorded")?,
                }
                write!(
                    f,
                    " (with {filed} of {stapled} stapled response(s) filed against the last path)"
                )
            }
            VerifyError::Runtime(e) => write!(
                f,
                "a runtime for certval's revocation checking could not be started: {e}"
            ),
        }
    }
}

impl std::error::Error for VerifyError {}

impl From<der::Error> for VerifyError {
    fn from(e: der::Error) -> Self {
        VerifyError::Der(e)
    }
}
