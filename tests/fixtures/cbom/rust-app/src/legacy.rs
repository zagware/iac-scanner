//! Legacy crypto: a CBOM fixture. Never compiled; see ../README.md.
use md5::{Digest, Md5};
use rsa::RsaPrivateKey;
use aes::Aes128;
use hmac::{Hmac, Mac};
use sha1::Sha1;
use openssl::ssl::{SslConnector, SslMethod, SslVersion};
use openssl::symm::Cipher;

type HmacSha1 = Hmac<Sha1>;

const KEY_BITS: usize = 1024;

pub fn legacy(data: &[u8], key: &[u8]) {
    // let old = Md5::new(); -- a comment, not code
    let mut hasher = Md5::new();
    hasher.update(data);
    let mut rng = rand::thread_rng();
    let weak = RsaPrivateKey::new(&mut rng, KEY_BITS).unwrap();
    let ecb = ecb::Encryptor::<Aes128>::new(key.into());
    let sha1 = ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, data);
    let mac = HmacSha1::new_from_slice(key).unwrap();
    let tdes = Cipher::des_ede3_cbc();
    let mut builder = SslConnector::builder(SslMethod::tls()).unwrap();
    builder.set_min_proto_version(Some(SslVersion::TLS1)).unwrap();
    if builder.min_proto_version() == Some(SslVersion::TLS1_3) {}
    let doc = r#"Sha256::new() inside a raw string"#;
}
