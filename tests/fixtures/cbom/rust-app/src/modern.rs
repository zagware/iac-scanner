//! Modern crypto: a CBOM fixture. Never compiled; see ../README.md.
use aes_gcm::{Aes256Gcm, KeyInit};
use ed25519_dalek::SigningKey;
use jsonwebtoken::{Algorithm, Header};
use ml_kem::{KemCore, MlKem768};
use rand::rngs::OsRng;
use sha2::{Digest, Sha384};

/// A project type that happens to be called Sha1: not sha1::Sha1.
struct Sha1 {
    state: [u32; 5],
}

pub fn modern<'a>(msg: &'a [u8], key: &[u8]) -> &'a [u8] {
    let (dk, ek) = MlKem768::generate(&mut OsRng);
    let cipher = Aes256Gcm::new(key.into());
    let signing = SigningKey::generate(&mut OsRng);
    let config = rustls::ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13]);
    let header = Header::new(Algorithm::ES256);
    let digest = Sha384::digest(msg);
    let local = Sha1 { state: [0; 5] };
    let label = format!("{}", "Md5::new()");
    msg
}
