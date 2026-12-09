use std::str::FromStr;

use aws_lc_rs::signature::{ML_DSA_44, ML_DSA_65, ML_DSA_87, VerificationAlgorithm};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use jsonwebtoken::errors::{Error as JwtError, ErrorKind};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use review_database as database;
use rustls::pki_types::CertificateDer;
use serde::Deserialize;
use serde::de::Error as SerdeError;
use x509_parser::der_parser::{asn1_rs::Oid, oid};
use x509_parser::oid_registry::{
    OID_EC_P256, OID_KEY_TYPE_EC_PUBLIC_KEY, OID_NIST_EC_P384, OID_PKCS1_RSAENCRYPTION,
};
use x509_parser::prelude::{SubjectPublicKeyInfo, X509Certificate, parse_x509_certificate};

#[derive(Debug, thiserror::Error)]
pub enum MtlsAuthError {
    #[error("Invalid token: {0}")]
    InvalidToken(String),
    #[error("JWT error: {0}")]
    JsonWebToken(#[from] jsonwebtoken::errors::Error),
}

/// Represents the identity extracted from a client certificate's DNS SAN.
///
/// SAN format: `<instance>.<service>.<host>.<domain>`
/// Example: `001.web-app.node-01.customer.internal`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MtlsIdentity {
    pub instance: String,
    pub service: String,
    pub host: String,
    pub domain: String,
}

/// Formats the identity of the connection that made a request.
pub(crate) struct Caller<'a>(pub(crate) Option<&'a MtlsIdentity>);

impl std::fmt::Display for Caller<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            Some(identity) => write!(
                f,
                "{}.{}.{}.{}",
                identity.instance, identity.service, identity.host, identity.domain
            ),
            None => f.write_str("an unauthenticated caller"),
        }
    }
}

/// Validates a client certificate and extracts its identity.
///
/// Implementations live in the `review` crate and are injected at runtime,
/// following the same pattern as [`crate::backend::CertManager`].
pub trait MtlsAuthenticator: Send + Sync {
    /// Validates the certificate and returns the parsed identity.
    ///
    /// # Errors
    ///
    /// Returns an error if the certificate cannot be parsed or does not meet
    /// the expected identity constraints (e.g., missing or invalid DNS SAN).
    fn authenticate(&self, cert: &CertificateDer<'static>) -> Result<MtlsIdentity, MtlsAuthError>;
}

const ERR_INVALID_JWT_HEADER: &str = "Invalid JWT header";
const ERR_MISSING_EC_PARAMS: &str = "Missing EC curve parameters";
const ERR_JWT_ALG_RSA_MISMATCH: &str = "JWT algorithm does not match RSA key";
const ERR_JWT_ALG_EC_MISMATCH: &str = "JWT algorithm does not match EC key";
const ERR_UNSUPPORTED_EC_CURVE: &str = "Unsupported EC curve";
const ERR_UNSUPPORTED_KEY_TYPE: &str = "Unsupported client certificate key type";
const ERR_INVALID_EC_KEY: &str = "Invalid EC key";
const ERR_INVALID_EC_ENCODING: &str = "Invalid EC public key encoding";
const ERR_MISSING_CUSTOMER_IDS: &str = "Missing customer_ids claim for non-admin role";

const OID_ML_DSA_44: Oid<'static> = oid!(2.16.840.1.101.3.4.3.17);
const OID_ML_DSA_65: Oid<'static> = oid!(2.16.840.1.101.3.4.3.18);
const OID_ML_DSA_87: Oid<'static> = oid!(2.16.840.1.101.3.4.3.19);

#[derive(Debug, serde::Deserialize)]
struct ContextClaims {
    #[serde(deserialize_with = "deserialize_role")]
    role: database::Role,
    customer_ids: Option<Vec<u32>>,
    exp: i64,
}

/// Validates a context JWT and returns its role, customer scope and expiration.
///
/// Uses the client certificate public key and the default 60-second JWT leeway.
///
/// # Errors
///
/// Returns an error if the JWT is invalid, does not match the certificate key, or lacks claims.
pub fn validate_context_jwt(
    token: &str,
    cert: &CertificateDer<'static>,
) -> Result<(database::Role, Option<Vec<u32>>, i64), MtlsAuthError> {
    let cert = parse_cert(cert)?;
    let pub_key = cert.public_key();
    let claims = match &pub_key.algorithm.algorithm {
        oid if *oid == OID_ML_DSA_44 => {
            decode_ml_dsa_claims(token, pub_key, "ML-DSA-44", &ML_DSA_44, 1312)
        }
        oid if *oid == OID_ML_DSA_65 => {
            decode_ml_dsa_claims(token, pub_key, "ML-DSA-65", &ML_DSA_65, 1952)
        }
        oid if *oid == OID_ML_DSA_87 => {
            decode_ml_dsa_claims(token, pub_key, "ML-DSA-87", &ML_DSA_87, 2592)
        }
        _ => decode_classical_claims(token, &cert),
    }?;

    if claims.customer_ids.is_none() && claims.role != database::Role::SystemAdministrator {
        return Err(MtlsAuthError::InvalidToken(
            ERR_MISSING_CUSTOMER_IDS.to_string(),
        ));
    }

    Ok((claims.role, claims.customer_ids, claims.exp))
}

fn decode_classical_claims(
    token: &str,
    cert: &X509Certificate<'_>,
) -> Result<ContextClaims, MtlsAuthError> {
    let header = decode_header(token)
        .map_err(|e| MtlsAuthError::InvalidToken(format!("{ERR_INVALID_JWT_HEADER}: {e}")))?;

    let (alg, key) = decoding_key_from_cert(cert, header.alg)?;
    Ok(decode::<ContextClaims>(token, &key, &Validation::new(alg))?.claims)
}

/// Verifies an ML-DSA context JWT by hand, because jsonwebtoken cannot.
///
/// The claim checks below reproduce what `Validation::new` enforces for
/// `decode_classical_claims`: a required `exp` checked with the default
/// leeway, and no `aud`. A change to the validation of either path must be
/// made in the other as well.
fn decode_ml_dsa_claims(
    token: &str,
    pub_key: &SubjectPublicKeyInfo<'_>,
    jose_alg: &str,
    verifier: &dyn VerificationAlgorithm,
    public_key_len: usize,
) -> Result<ContextClaims, MtlsAuthError> {
    // jsonwebtoken does not recognize the RFC 9964 JOSE algorithm names.
    #[derive(Deserialize)]
    struct ProtectedHeader {
        alg: String,
        b64: Option<bool>,
        crit: Option<Vec<String>>,
    }

    #[derive(Deserialize)]
    struct Claims {
        #[serde(flatten)]
        context: ContextClaims,
        aud: Option<serde_json::Value>,
    }

    let invalid_token = || JwtError::from(ErrorKind::InvalidToken);
    let (signing_input, signature) = token.rsplit_once('.').ok_or_else(invalid_token)?;
    let (header, payload) = signing_input.split_once('.').ok_or_else(invalid_token)?;
    if payload.contains('.') {
        return Err(invalid_token().into());
    }

    let header: ProtectedHeader =
        serde_json::from_slice(&decode_jwt_part(header)?).map_err(JwtError::from)?;
    if header.alg != jose_alg {
        return Err(MtlsAuthError::InvalidToken(
            "JWT algorithm does not match ML-DSA key".to_string(),
        ));
    }
    if header.b64 == Some(false)
        || header
            .crit
            .is_some_and(|crit| crit != ["b64"] || header.b64.is_none())
    {
        return Err(invalid_token().into());
    }

    let key = &pub_key.subject_public_key;
    if pub_key.algorithm.parameters.is_some()
        || key.unused_bits != 0
        || key.data.len() != public_key_len
    {
        return Err(MtlsAuthError::InvalidToken(
            "Invalid ML-DSA public key encoding".to_string(),
        ));
    }
    verifier
        .verify_sig(
            &key.data,
            // RFC 9964 uses pure ML-DSA with an empty context.
            signing_input.as_bytes(),
            &decode_jwt_part(signature)?,
        )
        .map_err(|_| JwtError::from(ErrorKind::InvalidSignature))?;

    let claims: Claims =
        serde_json::from_slice(&decode_jwt_part(payload)?).map_err(JwtError::from)?;
    let exp = u64::try_from(claims.context.exp)
        .map_err(|_| JwtError::from(ErrorKind::InvalidClaimFormat("exp".to_string())))?;
    if exp < jsonwebtoken::get_current_timestamp().saturating_sub(Validation::default().leeway) {
        return Err(JwtError::from(ErrorKind::ExpiredSignature).into());
    }
    if claims.aud.is_some() {
        return Err(JwtError::from(ErrorKind::InvalidAudience).into());
    }
    Ok(claims.context)
}

fn decode_jwt_part(part: &str) -> jsonwebtoken::errors::Result<Vec<u8>> {
    Ok(URL_SAFE_NO_PAD.decode(part)?)
}

fn parse_cert<'a>(cert: &'a CertificateDer<'static>) -> Result<X509Certificate<'a>, MtlsAuthError> {
    let (_, cert) = parse_x509_certificate(cert.as_ref())
        .map_err(|e| MtlsAuthError::InvalidToken(format!("Invalid client certificate: {e:?}")))?;
    Ok(cert)
}

fn decoding_key_from_cert(
    cert: &X509Certificate<'_>,
    header_alg: Algorithm,
) -> Result<(Algorithm, DecodingKey), MtlsAuthError> {
    let pub_key = cert.public_key();
    let alg_oid = &pub_key.algorithm.algorithm;

    if alg_oid == &OID_PKCS1_RSAENCRYPTION {
        let jwt_alg = match header_alg {
            Algorithm::RS256 | Algorithm::RS384 | Algorithm::RS512 => header_alg,
            _ => {
                return Err(MtlsAuthError::InvalidToken(
                    ERR_JWT_ALG_RSA_MISMATCH.to_string(),
                ));
            }
        };
        let key = DecodingKey::from_rsa_der(&pub_key.subject_public_key.data);
        return Ok((jwt_alg, key));
    }

    if alg_oid == &OID_KEY_TYPE_EC_PUBLIC_KEY {
        let curve_oid = pub_key
            .algorithm
            .parameters
            .as_ref()
            .and_then(|params| params.as_oid().ok())
            .ok_or_else(|| MtlsAuthError::InvalidToken(ERR_MISSING_EC_PARAMS.to_string()))?;
        let (curve_alg, coord_len) = if curve_oid == OID_EC_P256 {
            (Algorithm::ES256, 32)
        } else if curve_oid == OID_NIST_EC_P384 {
            (Algorithm::ES384, 48)
        } else {
            return Err(MtlsAuthError::InvalidToken(
                ERR_UNSUPPORTED_EC_CURVE.to_string(),
            ));
        };

        if header_alg != curve_alg {
            return Err(MtlsAuthError::InvalidToken(
                ERR_JWT_ALG_EC_MISMATCH.to_string(),
            ));
        }

        let (x, y) = ec_point_to_components(&pub_key.subject_public_key.data, coord_len)?;
        let key = DecodingKey::from_ec_components(&x, &y)
            .map_err(|e| MtlsAuthError::InvalidToken(format!("{ERR_INVALID_EC_KEY}: {e}")))?;
        return Ok((curve_alg, key));
    }

    Err(MtlsAuthError::InvalidToken(
        ERR_UNSUPPORTED_KEY_TYPE.to_string(),
    ))
}

fn ec_point_to_components(
    point: &[u8],
    coord_len: usize,
) -> Result<(String, String), MtlsAuthError> {
    if point.len() != 1 + (2 * coord_len) || point.first() != Some(&0x04) {
        return Err(MtlsAuthError::InvalidToken(
            ERR_INVALID_EC_ENCODING.to_string(),
        ));
    }

    let x = point
        .get(1..=coord_len)
        .ok_or_else(|| MtlsAuthError::InvalidToken(ERR_INVALID_EC_ENCODING.to_string()))?;
    let y = point
        .get((1 + coord_len)..)
        .ok_or_else(|| MtlsAuthError::InvalidToken(ERR_INVALID_EC_ENCODING.to_string()))?;
    let x = URL_SAFE_NO_PAD.encode(x);
    let y = URL_SAFE_NO_PAD.encode(y);
    Ok((x, y))
}

fn deserialize_role<'de, D>(deserializer: D) -> Result<database::Role, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw = String::deserialize(deserializer)?;
    database::Role::from_str(&raw).map_err(D::Error::custom)
}

#[cfg(test)]
mod tests {
    use base64::Engine as _;
    use jiff::SignedDuration;
    use jsonwebtoken::{EncodingKey, Header, encode, errors::ErrorKind};
    use rcgen::{
        CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256, PKCS_ML_DSA_44, PKCS_ML_DSA_65,
        PKCS_ML_DSA_87, PKCS_RSA_SHA256, SignatureAlgorithm, SigningKey,
    };
    use review_database as database;
    use rustls::pki_types::CertificateDer;
    use serde::Serialize;
    use serde_json::json;
    use x509_parser::prelude::FromDer;

    use super::{
        Algorithm, ERR_JWT_ALG_EC_MISMATCH, ERR_MISSING_CUSTOMER_IDS, ML_DSA_44, MtlsAuthError,
        SubjectPublicKeyInfo, URL_SAFE_NO_PAD, decode_ml_dsa_claims, validate_context_jwt,
    };

    const CUSTOMER_ID: u32 = 42;
    const ROLE: &str = "System Administrator";
    const NON_ADMIN_ROLE: &str = "Security Administrator";
    const SERVICE_DNS: &str = "edge.aice-web-next.example.com";
    const HEADER_ALG_RS256: &str = "RS256";
    const HEADER_TYP_JWT: &str = "JWT";
    const SIGNATURE_PLACEHOLDER: &str = "signature";
    const ML_DSA_CASES: [(&str, &SignatureAlgorithm); 3] = [
        ("ML-DSA-44", &PKCS_ML_DSA_44),
        ("ML-DSA-65", &PKCS_ML_DSA_65),
        ("ML-DSA-87", &PKCS_ML_DSA_87),
    ];

    #[derive(Serialize)]
    struct TestClaims<'a> {
        role: &'a str,
        customer_ids: Option<Vec<u32>>,
        exp: i64,
    }

    #[derive(Serialize)]
    struct MissingCustomerIdsClaims<'a> {
        role: &'a str,
        exp: i64,
    }

    fn build_ec_cert(dns_name: &str) -> (CertificateDer<'static>, Vec<u8>) {
        let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
            .expect("PKCS_ECDSA_P256_SHA256 is supported in tests");
        let params = CertificateParams::new(vec![dns_name.to_string()])
            .expect("test SANs are valid DNS names");
        let cert = params
            .self_signed(&key_pair)
            .expect("generated key pair and params are valid for rcgen");
        let cert_der = CertificateDer::from(cert.der().to_vec());
        let key_der = key_pair.serialize_der();
        (cert_der, key_der)
    }

    fn sign_token(exp: i64, customer_ids: Option<Vec<u32>>, key_der: &[u8]) -> String {
        let claims = TestClaims {
            role: ROLE,
            customer_ids,
            exp,
        };
        let header = Header::new(Algorithm::ES256);
        encode(&header, &claims, &EncodingKey::from_ec_der(key_der))
            .expect("key_der was generated by rcgen and matches ES256")
    }

    fn unsigned_token(exp: i64) -> String {
        let header = json!({
            "alg": HEADER_ALG_RS256,
            "typ": HEADER_TYP_JWT
        });
        let claims = json!({
            "role": ROLE,
            "customer_ids": [CUSTOMER_ID],
            "exp": exp
        });
        let header = super::URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(&header).expect("header is a valid JSON object"));
        let claims = super::URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(&claims).expect("claims are a valid JSON object"));
        let signature = super::URL_SAFE_NO_PAD.encode(SIGNATURE_PLACEHOLDER.as_bytes());
        format!("{header}.{claims}.{signature}")
    }

    #[test]
    fn context_jwt_validates_role_and_customer_ids() {
        let (cert, key_der) = build_ec_cert(SERVICE_DNS);
        let exp = (jiff::Timestamp::now() + SignedDuration::from_mins(5)).as_second();
        let token = sign_token(exp, Some(vec![CUSTOMER_ID]), &key_der);
        let (role, customer_ids, returned_exp) =
            validate_context_jwt(&token, &cert).expect("token is signed by the test key");
        assert_eq!(returned_exp, exp);
        assert_eq!(role, database::Role::SystemAdministrator);
        assert_eq!(customer_ids, Some(vec![CUSTOMER_ID]));
    }

    #[test]
    fn context_jwt_rejects_expired_token() {
        let (cert, key_der) = build_ec_cert(SERVICE_DNS);
        let exp = (jiff::Timestamp::now() - SignedDuration::from_mins(5)).as_second();
        let token = sign_token(exp, Some(vec![CUSTOMER_ID]), &key_der);
        let err = validate_context_jwt(&token, &cert).expect_err("token is already expired");
        match err {
            MtlsAuthError::InvalidToken(_) | MtlsAuthError::JsonWebToken(_) => {}
        }
    }

    #[test]
    fn context_jwt_rejects_missing_customer_ids_for_non_admin() {
        let (cert, key_der) = build_ec_cert(SERVICE_DNS);
        let exp = (jiff::Timestamp::now() + SignedDuration::from_mins(5)).as_second();
        let claims = TestClaims {
            role: NON_ADMIN_ROLE,
            customer_ids: None,
            exp,
        };
        let header = Header::new(Algorithm::ES256);
        let token = encode(&header, &claims, &EncodingKey::from_ec_der(&key_der))
            .expect("key_der was generated by rcgen and matches ES256");

        let err = validate_context_jwt(&token, &cert).expect_err("non-admins require customer_ids");
        match err {
            MtlsAuthError::InvalidToken(msg) => {
                assert_eq!(msg, ERR_MISSING_CUSTOMER_IDS);
            }
            MtlsAuthError::JsonWebToken(_) => {
                panic!("missing customer_ids should be detected after JWT decoding");
            }
        }
    }

    #[test]
    fn context_jwt_allows_missing_customer_ids_for_admin() {
        let (cert, key_der) = build_ec_cert(SERVICE_DNS);
        let exp = (jiff::Timestamp::now() + SignedDuration::from_mins(5)).as_second();
        let claims = MissingCustomerIdsClaims { role: ROLE, exp };
        let header = Header::new(Algorithm::ES256);
        let token = encode(&header, &claims, &EncodingKey::from_ec_der(&key_der))
            .expect("key_der was generated by rcgen and matches ES256");

        let (role, customer_ids, returned_exp) =
            validate_context_jwt(&token, &cert).expect("admin can omit customer_ids");
        assert_eq!(returned_exp, exp);
        assert_eq!(role, database::Role::SystemAdministrator);
        assert_eq!(customer_ids, None);
    }

    #[test]
    fn context_jwt_validates_rsa_signatures() {
        let key = KeyPair::generate_for(&PKCS_RSA_SHA256).unwrap();
        let cert = cert_for_key(&key);
        let exp = (jiff::Timestamp::now() + SignedDuration::from_mins(5)).as_second();
        let claims = MissingCustomerIdsClaims { role: ROLE, exp };
        let encoding_key = EncodingKey::from_rsa_pem(key.serialize_pem().as_bytes()).unwrap();
        for alg in [Algorithm::RS256, Algorithm::RS384, Algorithm::RS512] {
            let token = encode(&Header::new(alg), &claims, &encoding_key).unwrap();
            assert_eq!(
                validate_context_jwt(&token, &cert).unwrap(),
                (database::Role::SystemAdministrator, None, exp),
            );
        }
    }

    fn cert_for_key(key: &KeyPair) -> CertificateDer<'static> {
        let params = CertificateParams::new(vec![SERVICE_DNS.to_string()]).unwrap();
        params.self_signed(key).unwrap().der().clone()
    }

    fn encode_jwt_json(value: &serde_json::Value) -> String {
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(value).unwrap())
    }

    fn sign_ml_dsa_token(key: &KeyPair, alg: &str, claims: &serde_json::Value) -> String {
        sign_ml_dsa_token_with_header(key, &json!({"alg": alg, "typ": "JWT"}), claims)
    }

    fn sign_ml_dsa_token_with_header(
        key: &KeyPair,
        header: &serde_json::Value,
        claims: &serde_json::Value,
    ) -> String {
        let header = encode_jwt_json(header);
        let payload = encode_jwt_json(claims);
        let input = format!("{header}.{payload}");
        let signature = URL_SAFE_NO_PAD.encode(key.sign(input.as_bytes()).unwrap());
        format!("{input}.{signature}")
    }

    #[test]
    fn context_jwt_verifies_each_ml_dsa_leaf_algorithm() {
        let exp = (jiff::Timestamp::now() + SignedDuration::from_mins(5)).as_second();
        let claims = json!({"role": NON_ADMIN_ROLE, "customer_ids": [CUSTOMER_ID], "exp": exp});
        let role = NON_ADMIN_ROLE.parse::<database::Role>().unwrap();
        for (jose_alg, key_alg) in ML_DSA_CASES {
            let key = KeyPair::generate_for(key_alg).unwrap();
            let cert = cert_for_key(&key);
            let token = sign_ml_dsa_token(&key, jose_alg, &claims);
            assert_eq!(
                validate_context_jwt(&token, &cert).unwrap(),
                (role, Some(vec![CUSTOMER_ID]), exp),
            );

            let (header, rest) = token.split_once('.').unwrap();
            let (_, signature) = rest.split_once('.').unwrap();
            let payload = encode_jwt_json(
                &json!({"role": NON_ADMIN_ROLE, "customer_ids": [CUSTOMER_ID + 1], "exp": exp}),
            );
            let tampered = format!("{header}.{payload}.{signature}");
            let other_key = KeyPair::generate_for(key_alg).unwrap();
            let wrong_key = sign_ml_dsa_token(&other_key, jose_alg, &claims);
            for invalid in [tampered, wrong_key] {
                let Err(MtlsAuthError::JsonWebToken(error)) = validate_context_jwt(&invalid, &cert)
                else {
                    panic!("{jose_alg} must reject an invalid signature");
                };
                assert!(matches!(error.kind(), ErrorKind::InvalidSignature));
            }

            for wrong_alg in ML_DSA_CASES
                .map(|(alg, _)| alg)
                .into_iter()
                .chain(["ES256", "none"])
            {
                if wrong_alg != jose_alg {
                    let invalid = sign_ml_dsa_token(&key, wrong_alg, &claims);
                    assert!(matches!(
                        validate_context_jwt(&invalid, &cert),
                        Err(MtlsAuthError::InvalidToken(message))
                            if message == "JWT algorithm does not match ML-DSA key"
                    ));
                }
            }

            let (ec_cert, _) = build_ec_cert(SERVICE_DNS);
            assert!(validate_context_jwt(&token, &ec_cert).is_err());
        }
    }

    #[test]
    fn context_jwt_preserves_claim_validation_for_ml_dsa() {
        let key = KeyPair::generate_for(&PKCS_ML_DSA_44).unwrap();
        let cert = cert_for_key(&key);
        let now = jiff::Timestamp::now().as_second();
        let within_leeway = now - 30;
        let verify = |claims| {
            let token = sign_ml_dsa_token(&key, "ML-DSA-44", &claims);
            validate_context_jwt(&token, &cert)
        };
        assert_eq!(
            verify(json!({"role": ROLE, "exp": within_leeway})).unwrap(),
            (database::Role::SystemAdministrator, None, within_leeway),
        );
        let Err(MtlsAuthError::JsonWebToken(error)) =
            verify(json!({"role": ROLE, "exp": now - 61}))
        else {
            panic!("expired token must be rejected");
        };
        assert!(matches!(error.kind(), ErrorKind::ExpiredSignature));
        assert!(matches!(
            verify(json!({"role": NON_ADMIN_ROLE, "exp": now + 300})),
            Err(MtlsAuthError::InvalidToken(message)) if message == ERR_MISSING_CUSTOMER_IDS
        ));
        for invalid_claims in [
            json!({"role": "invalid", "exp": now + 300}),
            json!({"role": ROLE}),
            json!({"role": ROLE, "exp": "invalid"}),
            json!({"role": ROLE, "exp": now + 300, "customer_ids": ["invalid"]}),
            json!({"role": ROLE, "exp": now + 300, "aud": "another service"}),
        ] {
            assert!(verify(invalid_claims).is_err());
        }
    }

    #[test]
    fn context_jwt_checks_ml_dsa_token_shape_and_critical_headers() {
        let key = KeyPair::generate_for(&PKCS_ML_DSA_44).unwrap();
        let cert = cert_for_key(&key);
        let exp = (jiff::Timestamp::now() + SignedDuration::from_mins(5)).as_second();
        let claims = json!({"role": ROLE, "exp": exp});
        let expected = (database::Role::SystemAdministrator, None, exp);

        // RFC 7797: `b64: true` is the default, so it may also be marked critical.
        for header in [
            json!({"alg": "ML-DSA-44", "b64": true}),
            json!({"alg": "ML-DSA-44", "b64": true, "crit": ["b64"]}),
        ] {
            let token = sign_ml_dsa_token_with_header(&key, &header, &claims);
            assert_eq!(validate_context_jwt(&token, &cert).unwrap(), expected);
        }

        let token = sign_ml_dsa_token(&key, "ML-DSA-44", &claims);
        let mut invalid = vec![
            token.rsplit_once('.').unwrap().0.to_string(),
            format!("{token}.{SIGNATURE_PLACEHOLDER}"),
        ];
        invalid.extend(
            [
                json!({"alg": "ML-DSA-44", "b64": false}),
                json!({"alg": "ML-DSA-44", "b64": false, "crit": ["b64"]}),
                json!({"alg": "ML-DSA-44", "crit": ["b64"]}),
                json!({"alg": "ML-DSA-44", "b64": true, "crit": ["exp"]}),
                json!({"alg": "ML-DSA-44", "b64": true, "crit": ["b64", "exp"]}),
            ]
            .iter()
            .map(|header| sign_ml_dsa_token_with_header(&key, header, &claims)),
        );
        for token in invalid {
            let Err(MtlsAuthError::JsonWebToken(error)) = validate_context_jwt(&token, &cert)
            else {
                panic!("{token} must be rejected as an invalid token");
            };
            assert!(matches!(error.kind(), ErrorKind::InvalidToken));
        }
    }

    #[test]
    fn context_jwt_rejects_non_canonical_ml_dsa_public_keys() {
        // DER TLV with a short- or two-byte long-form length.
        fn der(tag: u8, content: &[u8]) -> Vec<u8> {
            let mut out = vec![tag];
            match u16::try_from(content.len()).unwrap() {
                len @ 0..=0x7f => out.push(u8::try_from(len).unwrap()),
                len => {
                    out.push(0x82);
                    out.extend(len.to_be_bytes());
                }
            }
            out.extend(content);
            out
        }
        // SubjectPublicKeyInfo for ML-DSA-44 (OID 2.16.840.1.101.3.4.3.17).
        fn spki(with_null_parameters: bool, unused_bits: u8, key_len: usize) -> Vec<u8> {
            let mut algorithm = der(
                0x06,
                &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11],
            );
            if with_null_parameters {
                algorithm.extend([0x05, 0x00]);
            }
            let mut bits = vec![unused_bits];
            bits.resize(key_len + 1, 0);
            let mut content = der(0x30, &algorithm);
            content.extend(der(0x03, &bits));
            der(0x30, &content)
        }

        let token = [
            encode_jwt_json(&json!({"alg": "ML-DSA-44"})),
            encode_jwt_json(&json!({"role": ROLE})),
            URL_SAFE_NO_PAD.encode(SIGNATURE_PLACEHOLDER),
        ]
        .join(".");
        let verify = |der: Vec<u8>| {
            let (rest, spki) = SubjectPublicKeyInfo::from_der(&der).unwrap();
            assert_eq!(rest, &[0_u8; 0]);
            decode_ml_dsa_claims(&token, &spki, "ML-DSA-44", &ML_DSA_44, 1312)
        };

        // A well-formed key passes the encoding check and fails on the signature.
        let Err(MtlsAuthError::JsonWebToken(error)) = verify(spki(false, 0, 1312)) else {
            panic!("a placeholder signature must be rejected");
        };
        assert!(matches!(error.kind(), ErrorKind::InvalidSignature));

        for der in [
            spki(true, 0, 1312),
            spki(false, 1, 1312),
            spki(false, 0, 1311),
            spki(false, 0, 1952),
        ] {
            assert!(matches!(
                verify(der),
                Err(MtlsAuthError::InvalidToken(message))
                    if message == "Invalid ML-DSA public key encoding"
            ));
        }
    }

    #[test]
    fn context_jwt_rejects_alg_mismatch() {
        let (cert, _key_der) = build_ec_cert(SERVICE_DNS);
        let exp = (jiff::Timestamp::now() + SignedDuration::from_mins(5)).as_second();
        let token = unsigned_token(exp);
        let err =
            validate_context_jwt(&token, &cert).expect_err("token header uses RS256 with EC cert");
        match err {
            MtlsAuthError::InvalidToken(msg) => {
                assert_eq!(msg, ERR_JWT_ALG_EC_MISMATCH);
            }
            MtlsAuthError::JsonWebToken(_) => {
                panic!("alg mismatch should be detected before JWT decoding");
            }
        }
    }
}
