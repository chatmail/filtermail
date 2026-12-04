use crate::smtp_responses::{LOCAL_ERROR_451, MALFORMED_DATA_554, NON_UTF8_554};
use bytes::Bytes;
use std::str::FromStr;
use std::sync::Arc;
use tokio::fs::File;
use tokio::io::AsyncReadExt;
use viadkim::Signer;
use viadkim::message_hash::BodyHasherStance;

/// DKIM selector used for signatures.
///
/// It's `opendkim` for backward compatibility - we are no longer depending on OpenDKIM.
const SELECTOR: &str = "opendkim";

/// Path to the DKIM private key.
const PRIVATE_KEY_PATH: &str = "/etc/dkimkeys/opendkim.private";

/// Pre-generated DKIM private key PEM for tests.
#[cfg(test)]
const TEST_DKIM_PRIVATE_KEY: &str = "-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIAgXiPH5szmdVoCcjN7r/swuGVTkWOMQLeFmoCJAcDmJ
-----END PRIVATE KEY-----";

/// Public key generated from `TEST_DKIM_PRIVATE_KEY`, base64 encoded DER.
#[cfg(test)]
const TEST_DKIM_PUBLIC_KEY: &str = "MCowBQYDK2VwAyEA1QHCX4X6j/obHOeL7puSIFsr8Kd7XQcupCD5S2rvYdU=";

pub struct DkimSigner {
    domain: viadkim::DomainName,
    selector: viadkim::Selector,
    signing_key: Arc<viadkim::SigningKey>,
    algorithm: viadkim::SigningAlgorithm,
}

impl DkimSigner {
    /// Creates a new [`DkimSigner`] using the provided domain.
    ///
    /// Loads the private key from [`PRIVATE_KEY_PATH`].
    pub async fn new(domain: &str) -> Result<Self, crate::error::Error> {
        let mut signing_key = String::new();
        File::open(PRIVATE_KEY_PATH)
            .await
            .inspect_err(|e| {
                log::error!("Error opening DKIM private key file ({PRIVATE_KEY_PATH}): {e}");
            })?
            .read_to_string(&mut signing_key)
            .await
            .inspect_err(|e| {
                log::error!("Error reading DKIM private key ({PRIVATE_KEY_PATH}): {e}");
            })?;

        Self::from_domain_and_private_key(domain, signing_key)
    }

    /// Same as `new`, but loads an insecure, known key from [`TEST_DKIM_PRIVATE_KEY`].
    ///
    /// Only for tests.
    #[cfg(test)]
    pub(crate) fn with_test_key(domain: &str) -> Result<Self, crate::error::Error> {
        Self::from_domain_and_private_key(domain, TEST_DKIM_PRIVATE_KEY.to_string())
    }

    /// Creates a new [`DkimSigner`] using the provided domain and private key.
    pub(crate) fn from_domain_and_private_key(
        domain: &str,
        signing_key: String,
    ) -> Result<Self, crate::error::Error> {
        let domain = viadkim::DomainName::new(domain)
            .inspect_err(|e| log::error!("Can't sign message, failed to parse headers: {e}"))?;

        let selector = viadkim::Selector::new(SELECTOR).inspect_err(|e| {
            log::error!("Can't sign message, failed to parse DKIM selector ({SELECTOR}): {e}");
        })?;

        let signing_key = Arc::new(viadkim::SigningKey::from_pkcs8_pem(&signing_key)?);

        let algorithm = viadkim::SigningAlgorithm::from_parts(
            signing_key.key_type(),
            viadkim::crypto::HashAlgorithm::Sha256,
        )
        .unwrap_or(
            // in practice, this is unreachable
            viadkim::SigningAlgorithm::RsaSha256,
        );

        Ok(Self {
            domain,
            selector,
            signing_key,
            algorithm,
        })
    }

    /// DKIM-signs the message and returns message bytes including the signature.
    pub async fn sign(&self, raw_mail: Bytes) -> Result<Bytes, String> {
        let mail_data = str::from_utf8(&raw_mail).or(Err(NON_UTF8_554))?;
        let (header, body) = mail_data.split_once("\r\n\r\n").unwrap_or(("", mail_data));
        let header_fields = viadkim::HeaderFields::from_str(header).map_err(|e| {
            log::error!("Can't sign message, failed to parse headers: {e}");
            MALFORMED_DATA_554
        })?;

        let request = viadkim::SignRequest::new(
            self.domain.clone(),
            self.selector.clone(),
            self.algorithm,
            self.signing_key.clone(),
        );

        let mut signer = Signer::prepare_signing(header_fields, [request]).map_err(|e| {
            log::error!("Failed to prepare DKIM signer: {e}");
            LOCAL_ERROR_451
        })?;

        'hasher: for chunk in body.as_bytes().chunks(8192) {
            if signer.process_body_chunk(chunk) == BodyHasherStance::Done {
                break 'hasher;
            }
        }

        let signature = match signer.sign().await.into_iter().next() {
            Some(Ok(output)) => output.format_header().to_string(),
            None => {
                // unreachable
                log::error!("DKIM signing failed.");
                return Err(LOCAL_ERROR_451.to_string());
            }
            Some(Err(err)) => {
                log::error!("DKIM signing failed: {err}");
                return Err(LOCAL_ERROR_451.to_string());
            }
        };

        let mut mail_signed = signature.as_bytes().to_vec();
        mail_signed.append(&mut b"\r\n".to_vec());
        mail_signed.append(&mut raw_mail.to_vec());
        Ok(Bytes::from_owner(mail_signed))
    }
}

#[cfg(test)]
mod tests {
    use crate::dkim_signer::{DkimSigner, TEST_DKIM_PUBLIC_KEY};
    use crate::dkim_verifier::DkimVerifier;
    use bytes::Bytes;
    use rstest::rstest;
    use testresult::TestResult;

    #[rstest]
    #[tokio::test]
    async fn test_sign_verify_offline() -> TestResult {
        const DOMAIN: &str = "example.org";
        let rdata = format!("v=DKIM1;k=ed25519;p={TEST_DKIM_PUBLIC_KEY};s=email;t=s");

        let verifier = DkimVerifier::mock(rdata);
        let message = Bytes::from("From: me <me@example.org>\r\n\r\nmessage\r\n");
        verifier.verify(&message, DOMAIN).await.unwrap_err();

        let signer = DkimSigner::with_test_key(DOMAIN)?;
        let message_signed = signer.sign(message).await?;
        verifier.verify(&message_signed, DOMAIN).await?;

        Ok(())
    }
}
