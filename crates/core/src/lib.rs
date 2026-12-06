//! Public-key verification; no network or persistent state. Issuance is feature-gated.
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use ed25519_dalek::{Signature, VerifyingKey};
use curve25519_dalek::edwards::CompressedEdwardsY;
use serde::{Deserialize, Serialize};
use std::{collections::HashSet, time::{SystemTime, UNIX_EPOCH}};

pub const ABI_VERSION: u32 = 1;
pub const MAX_TOKEN: usize = 65_536;
pub const MAX_REQUEST: usize = 131_072;
const MAX_TIME: i64 = 253_402_300_799;
const DOMAIN: &[u8] = b"LicenseKit/v1\0";

#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Valid = 0, InvalidInput = 1, InvalidToken = 2, UnknownKey = 3,
    InvalidSignature = 4, WrongProduct = 5, WrongDevice = 6,
    NotYetValid = 7, Expired = 8, FeatureDenied = 9, ClockInvalid = 10,
    ClockRollback = 11, UnsupportedSchema = 12, Internal = 99,
}
impl std::fmt::Display for Status {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { write!(f, "{:?}", self) }
}
impl std::error::Error for Status {}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Claims {
    pub schema: u32,
    pub license_id: String,
    pub product: String,
    pub tier: String,
    pub features: Vec<String>,
    pub issued_at: i64,
    pub not_before: i64,
    // Explicit null means perpetual/unbound; a missing field is rejected.
    #[serde(deserialize_with = "required_nullable")]
    pub expires_at: Option<i64>,
    #[serde(deserialize_with = "required_nullable")]
    pub device_id: Option<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedKey { pub kid: String, pub public_key: String }
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub token: String,
    pub trusted_keys: Vec<TrustedKey>,
    pub product: String,
    pub device_id: Option<String>,
    pub feature: Option<String>,
    pub last_seen_unix: Option<i64>,
    /// Set by the host for managed leases; never from untrusted token data.
    #[serde(default)]
    pub lease_max_seconds: Option<i64>,
}
fn required_nullable<'de, D, T>(d: D) -> Result<Option<T>, D::Error>
where D: serde::Deserializer<'de>, T: Deserialize<'de> { Option::<T>::deserialize(d) }
fn id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 128 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_:".contains(&b))
}
// Dots are allowed in product/feature/device identifiers, but not token key IDs.
fn scoped_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 128 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_:.".contains(&b))
}
fn time_ok(t: i64) -> bool { (0..=MAX_TIME).contains(&t) }
fn validate_claims(c: &Claims) -> Result<(), Status> {
    if c.schema != 1 { return Err(Status::UnsupportedSchema); }
    if !scoped_id(&c.license_id) || !scoped_id(&c.product) || !scoped_id(&c.tier)
        || c.device_id.as_deref().is_some_and(|x| !scoped_id(x))
        || c.features.len() > 128 || !time_ok(c.issued_at) || !time_ok(c.not_before)
        || c.issued_at > c.not_before
        || c.expires_at.is_some_and(|x| !time_ok(x) || x <= c.not_before) {
        return Err(Status::InvalidToken);
    }
    let mut seen = HashSet::new();
    if c.features.iter().any(|x| !scoped_id(x) || !seen.insert(x)) { return Err(Status::InvalidToken); }
    Ok(())
}
fn decode(s: &str) -> Result<Vec<u8>, Status> {
    let b = B64.decode(s).map_err(|_| Status::InvalidToken)?;
    if B64.encode(&b) != s { return Err(Status::InvalidToken); }
    Ok(b)
}
fn message(kid: &str, payload: &str) -> Vec<u8> {
    let mut m = Vec::with_capacity(DOMAIN.len() + kid.len() + 1 + payload.len());
    m.extend_from_slice(DOMAIN); m.extend_from_slice(kid.as_bytes()); m.push(b'.'); m.extend_from_slice(payload.as_bytes()); m
}
// Shared hybrid policy: canonical encoding and non-small-order prime subgroup.
fn strict_point(raw: &[u8; 32]) -> bool {
    CompressedEdwardsY(*raw).decompress().is_some_and(|p|
        p.compress().to_bytes() == *raw && !p.is_small_order() && p.is_torsion_free())
}
fn key(k: &str) -> Result<VerifyingKey, Status> {
    if k.len() != 43 { return Err(Status::InvalidInput); }
    let raw: [u8; 32] = decode(k).map_err(|_| Status::InvalidInput)?.try_into().map_err(|_| Status::InvalidInput)?;
    if !strict_point(&raw) { return Err(Status::InvalidInput); }
    let key = VerifyingKey::from_bytes(&raw).map_err(|_| Status::InvalidInput)?;
    Ok(key)
}
pub fn unix_now() -> Result<i64, Status> {
    let t: i64 = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_| Status::ClockInvalid)?.as_secs().try_into().map_err(|_| Status::ClockInvalid)?;
    if !time_ok(t) { return Err(Status::ClockInvalid); }
    Ok(t)
}
/// Application supplies trusted product, pinned keys and optional durable high-water time.
/// Do not populate policy fields from a customer-controlled license or configuration.
pub fn verify_at(r: &Request, now: i64) -> Result<Claims, Status> {
    if !time_ok(now) || r.last_seen_unix.is_some_and(|t| !time_ok(t)) { return Err(Status::ClockInvalid); }
    if r.last_seen_unix.is_some_and(|t| t.saturating_sub(now) > 120) { return Err(Status::ClockRollback); }
    let effective = now.max(r.last_seen_unix.unwrap_or(now));
    if !scoped_id(&r.product) || r.device_id.as_deref().is_some_and(|x| !scoped_id(x))
        || r.feature.as_deref().is_some_and(|x| !scoped_id(x)) || r.trusted_keys.is_empty() || r.trusted_keys.len() > 16 {
        return Err(Status::InvalidInput);
    }
    let mut keys = HashSet::new();
    for k in &r.trusted_keys { if !id(&k.kid) || !keys.insert(&k.kid) { return Err(Status::InvalidInput); } key(&k.public_key)?; }
    if r.token.is_empty() || r.token.len() > MAX_TOKEN { return Err(Status::InvalidToken); }
    let mut parts = r.token.split('.');
    let (Some("LK1"), Some(kid), Some(payload), Some(sig), None) = (parts.next(), parts.next(), parts.next(), parts.next(), parts.next()) else { return Err(Status::InvalidToken); };
    if !id(kid) || payload.is_empty() || sig.len() != 86 { return Err(Status::InvalidToken); }
    let k = r.trusted_keys.iter().find(|k| k.kid == kid).ok_or(Status::UnknownKey)?;
    let raw_sig = decode(sig)?;
    let signature = Signature::from_slice(&raw_sig).map_err(|_| Status::InvalidToken)?;
    let signature_point: &[u8; 32] = raw_sig[..32].try_into().map_err(|_| Status::InvalidToken)?;
    if !strict_point(signature_point) { return Err(Status::InvalidSignature); }
    key(&k.public_key)?.verify_strict(&message(kid, payload), &signature).map_err(|_| Status::InvalidSignature)?;
    let raw_claims = decode(payload)?;
    // serde derives can accept positional arrays for structs; LK1 requires objects.
    if raw_claims.iter().copied().find(|b| !b.is_ascii_whitespace()) != Some(b'{') {
        return Err(Status::InvalidToken);
    }
    let c: Claims = serde_json::from_slice(&raw_claims).map_err(|_| Status::InvalidToken)?;
    validate_claims(&c)?;
    if c.product != r.product { return Err(Status::WrongProduct); }
    if let Some(bound) = &c.device_id { if Some(bound.as_str()) != r.device_id.as_deref() { return Err(Status::WrongDevice); } }
    if let Some(max) = r.lease_max_seconds {
        if !(1..=86_400).contains(&max) { return Err(Status::InvalidInput); }
        if r.device_id.is_none() || c.device_id.is_none() || c.issued_at != c.not_before
            || c.expires_at.map_or(true, |end| end - c.issued_at > max) {
            return Err(Status::InvalidToken);
        }
    }
    if effective < c.not_before { return Err(Status::NotYetValid); }
    if c.expires_at.is_some_and(|t| effective >= t) { return Err(Status::Expired); }
    if let Some(f) = &r.feature { if !c.features.contains(f) { return Err(Status::FeatureDenied); } }
    Ok(c)
}
pub fn verify(r: &Request) -> Result<Claims, Status> { verify_at(r, unix_now()?) }
pub fn verify_json_at(bytes: &[u8], now: i64) -> Status {
    if bytes.is_empty() || bytes.len() > MAX_REQUEST { return Status::InvalidInput; }
    // Reject positional arrays at the request and trusted-key struct boundaries.
    let shape: serde_json::Value = match serde_json::from_slice(bytes) {
        Ok(v) => v, Err(_) => return Status::InvalidInput,
    };
    if !shape.is_object() || !shape.get("trusted_keys").and_then(|v|v.as_array())
        .is_some_and(|keys|keys.iter().all(|k|k.is_object())) {
        return Status::InvalidInput;
    }
    // Typed deserialization of original bytes (not Value) rejects duplicates.
    let r: Request = match serde_json::from_slice(bytes) { Ok(r) => r, Err(_) => return Status::InvalidInput };
    match verify_at(&r, now) { Ok(_) => Status::Valid, Err(e) => e }
}
pub fn verify_json(bytes: &[u8]) -> Status { match unix_now() { Ok(t) => verify_json_at(bytes, t), Err(e) => e } }

#[cfg(feature = "issuer")]
pub fn issue(kid: &str, signing: &ed25519_dalek::SigningKey, claims: &Claims) -> Result<String, Status> {
    use ed25519_dalek::Signer;
    if !id(kid) { return Err(Status::InvalidInput); }
    validate_claims(claims)?;
    let payload = B64.encode(serde_json::to_vec(claims).map_err(|_| Status::Internal)?);
    let sig = B64.encode(signing.sign(&message(kid, &payload)).to_bytes());
    let token = format!("LK1.{kid}.{payload}.{sig}");
    if token.len() > MAX_TOKEN { return Err(Status::InvalidToken); }
    Ok(token)
}

#[cfg(test)]
mod tests {
    use super::*;
    const REQUEST: &[u8] = include_bytes!("../../../tests/fixture-request.json");
    const NOW: i64 = 1_800_000_000;
    fn req() -> Request { serde_json::from_slice(REQUEST).unwrap() }
    #[test] fn signed_fixture() { assert_eq!(verify_json_at(REQUEST, NOW), Status::Valid); }
    #[test] fn boundaries() {
        let r = req(); assert_eq!(verify_at(&r, 1_799_999_999), Err(Status::NotYetValid));
        assert!(verify_at(&r, NOW + 59).is_ok()); assert_eq!(verify_at(&r, NOW + 60), Err(Status::Expired));
    }
    #[test] fn scope() {
        let mut r = req(); r.product = "other".into(); assert_eq!(verify_at(&r, NOW), Err(Status::WrongProduct));
        r = req(); r.device_id = None; assert_eq!(verify_at(&r, NOW), Err(Status::WrongDevice));
        r = req(); r.feature = Some("missing".into()); assert_eq!(verify_at(&r, NOW), Err(Status::FeatureDenied));
    }
    #[test] fn tampering_and_key_selection() {
        let mut r = req(); let mut p: Vec<String> = r.token.split('.').map(str::to_owned).collect(); p[2].replace_range(0..1, "A"); r.token = p.join("."); assert_eq!(verify_at(&r, NOW), Err(Status::InvalidSignature));
        r = req(); r.trusted_keys[0].kid = "other".into(); assert_eq!(verify_at(&r, NOW), Err(Status::UnknownKey));
        r = req(); r.trusted_keys.push(r.trusted_keys[0].clone()); assert_eq!(verify_at(&r, NOW), Err(Status::InvalidInput));
    }
    #[test] fn explicit_nullable_claims() {
        let mut json: serde_json::Value = serde_json::from_str(include_str!("../../../tests/fixture-claims.json")).unwrap();
        json.as_object_mut().unwrap().remove("expires_at");
        assert!(serde_json::from_value::<Claims>(json).is_err());
    }
    #[test] fn managed_policy() {
        let mut r = req(); r.lease_max_seconds = Some(60);
        assert!(verify_at(&r, NOW).is_ok());
        r.lease_max_seconds = Some(59); assert_eq!(verify_at(&r, NOW), Err(Status::InvalidToken));
        r.lease_max_seconds = Some(0); assert_eq!(verify_at(&r, NOW), Err(Status::InvalidInput));
    }
    #[test] fn clock_and_input() {
        let mut r = req(); r.last_seen_unix = Some(NOW + 121); assert_eq!(verify_at(&r, NOW), Err(Status::ClockRollback));
        r.last_seen_unix = Some(NOW + 60); assert_eq!(verify_at(&r, NOW), Err(Status::Expired));
        assert_eq!(verify_json_at(b"{}", NOW), Status::InvalidInput); assert_eq!(verify_json_at(&vec![0; MAX_REQUEST+1], NOW), Status::InvalidInput);
        assert_eq!(verify_at(&r, -1), Err(Status::ClockInvalid));
    }
    #[cfg(feature = "issuer")]
    #[test] fn issuer_roundtrip() {
        let sk = ed25519_dalek::SigningKey::from_bytes(&[42; 32]);
        let mut r = req(); let mut c = verify_at(&r, NOW).unwrap(); c.expires_at = None;
        r.token = issue("rotated", &sk, &c).unwrap(); r.trusted_keys.push(TrustedKey { kid:"rotated".into(), public_key:B64.encode(sk.verifying_key().to_bytes()) });
        assert!(verify_at(&r, NOW + 600).is_ok());
        c.features.push(c.features[0].clone()); assert_eq!(issue("rotated", &sk, &c), Err(Status::InvalidToken));
    }
}

pub mod managed;
