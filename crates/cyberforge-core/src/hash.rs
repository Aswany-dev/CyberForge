use md5::{Digest as Md5Digest, Md5};
use sha1::Sha1;
use sha2::Sha256;

/// Deterministic lowercase hex SHA-256 digest (pure Rust, zero host I/O).
pub fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    hex::encode(hasher.finalize())
}

/// Deterministic lowercase hex SHA-1 digest (educational legacy hash comparisons).
pub fn sha1_hex(input: &str) -> String {
    let mut hasher = Sha1::new();
    hasher.update(input.as_bytes());
    hex::encode(hasher.finalize())
}

/// Deterministic lowercase hex MD5 digest (educational legacy hash comparisons).
pub fn md5_hex(input: &str) -> String {
    let mut hasher = Md5::new();
    hasher.update(input.as_bytes());
    hex::encode(hasher.finalize())
}
