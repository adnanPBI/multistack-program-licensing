//! Offline-only Rust host: trust pins and product are compile-time constants;
//! call `require` before every protected action and act only on `Ok`.

use std::env;
use std::fs;
use std::process::ExitCode;

use licensekit_core::{verify, verify_at, Claims, Request, Status, TrustedKey};

const PRODUCT: &str = "com.digitavision.example";
const KID: &str = "test-1";

fn trusted_keys() -> Vec<TrustedKey> {
    // TEST pin (tests/fixture-public.txt). Replace with your production key.
    vec![TrustedKey {
        kid: KID.to_string(),
        public_key: include_str!("../../../tests/fixture-public.txt")
            .trim()
            .to_string(),
    }]
}

fn request(
    token: &str,
    device_id: Option<String>,
    feature: Option<String>,
    last_seen_unix: Option<i64>,
) -> Request {
    Request {
        token: token.to_string(),
        trusted_keys: trusted_keys(),
        product: PRODUCT.to_string(),
        device_id,
        feature,
        last_seen_unix,
        lease_max_seconds: None,
    }
}

/// Fail-closed guard. Only `Ok` authorizes; a denial never falls back.
fn require(request: &Request) -> Result<Claims, Status> {
    verify(request)
}

fn usage(prog: &str) {
    eprintln!(
        "usage: {prog} verify --license FILE [--feature NAME] [--device ID] [--last-seen UNIX]"
    );
}

fn parse(args: &[String]) -> Option<(String, Option<String>, Option<String>, Option<i64>)> {
    let mut license = None;
    let mut feature = None;
    let mut device = None;
    let mut last_seen = None;
    let mut i = 0;
    while i < args.len() {
        let value = args.get(i + 1)?.clone();
        match args[i].as_str() {
            "--license" => license = Some(value),
            "--feature" => feature = Some(value),
            "--device" => device = Some(value),
            "--last-seen" => last_seen = Some(value.parse().ok()?),
            _ => return None,
        }
        i += 2;
    }
    Some((license?, feature, device, last_seen))
}

fn main() -> ExitCode {
    let mut argv = env::args();
    let prog = argv.next().unwrap_or_else(|| "host".into());
    let args: Vec<String> = argv.collect();
    if args.first().map(String::as_str) != Some("verify") {
        usage(&prog);
        return ExitCode::from(2);
    }
    let Some((path, feature, device, last_seen)) = parse(&args[1..]) else {
        usage(&prog);
        return ExitCode::from(2);
    };
    let token = match fs::read_to_string(&path) {
        Ok(token) => token,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(2);
        }
    };
    match require(&request(token.trim(), device, feature, last_seen)) {
        Ok(claims) => {
            println!("VALID {} {}", claims.product, claims.tier);
            ExitCode::SUCCESS
        }
        Err(status) => {
            println!("{status}");
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_800_000_000;
    const FIXTURE_TOKEN: &str = include_str!("../../../tests/fixture-token.lk");

    fn fixture(device: Option<&str>, feature: Option<&str>) -> Request {
        request(
            FIXTURE_TOKEN.trim(),
            device.map(str::to_string),
            feature.map(str::to_string),
            None,
        )
    }

    #[test]
    fn fixture_is_valid() {
        assert!(verify_at(&fixture(Some("installation-001"), Some("export")), NOW).is_ok());
    }

    #[test]
    fn not_yet_valid_and_expired() {
        assert_eq!(
            verify_at(&fixture(Some("installation-001"), None), NOW - 1),
            Err(Status::NotYetValid)
        );
        assert_eq!(
            verify_at(&fixture(Some("installation-001"), None), NOW + 60),
            Err(Status::Expired)
        );
    }

    #[test]
    fn scope_denials() {
        let mut wrong_product = fixture(Some("installation-001"), None);
        wrong_product.product = "other".into();
        assert_eq!(verify_at(&wrong_product, NOW), Err(Status::WrongProduct));

        assert_eq!(
            verify_at(&fixture(None, None), NOW),
            Err(Status::WrongDevice)
        );
        assert_eq!(
            verify_at(&fixture(Some("installation-001"), Some("premium")), NOW),
            Err(Status::FeatureDenied)
        );
    }

    #[test]
    fn unknown_key_and_tamper() {
        let mut unknown = fixture(Some("installation-001"), None);
        unknown.trusted_keys[0].kid = "other".into();
        assert_eq!(verify_at(&unknown, NOW), Err(Status::UnknownKey));

        let mut tampered = fixture(Some("installation-001"), None);
        let mut parts: Vec<String> = tampered.token.split('.').map(str::to_string).collect();
        let first = if parts[2].starts_with('A') { "B" } else { "A" };
        parts[2] = format!("{first}{}", &parts[2][1..]);
        tampered.token = parts.join(".");
        assert_eq!(verify_at(&tampered, NOW), Err(Status::InvalidSignature));
    }

    #[test]
    fn clock_rollback() {
        let mut rolled = fixture(Some("installation-001"), None);
        rolled.last_seen_unix = Some(NOW + 121);
        assert_eq!(verify_at(&rolled, NOW), Err(Status::ClockRollback));
    }
}
