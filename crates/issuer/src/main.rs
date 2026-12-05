use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use ed25519_dalek::SigningKey;
use licensekit_core::Claims;
use rand_core::{OsRng, RngCore};
use std::{error::Error, fs::{self, OpenOptions}, io::{Read, Write}, path::Path};
use zeroize::Zeroizing;
fn read_key(path: &Path) -> Result<SigningKey, Box<dyn Error>> {
    let f = fs::File::open(path)?;
    #[cfg(unix)] { use std::os::unix::fs::PermissionsExt; if f.metadata()?.permissions().mode() & 0o077 != 0 { return Err("private key must be owner-only (chmod 600)".into()); } }
    let mut raw = Zeroizing::new(String::new()); f.take(128).read_to_string(&mut raw)?;
    let s = raw.trim_end_matches(['\n','\r']); if s.len() != 43 { return Err("invalid private key length".into()); }
    let decoded = Zeroizing::new(B64.decode(s)?);
    let mut bytes = Zeroizing::new([0u8;32]); if decoded.len()!=32 { return Err("invalid private key".into()); } bytes.copy_from_slice(&decoded);
    Ok(SigningKey::from_bytes(&bytes))
}
fn keygen(path: &Path) -> Result<(), Box<dyn Error>> {
    let mut bytes = Zeroizing::new([0u8;32]); OsRng.try_fill_bytes(&mut bytes[..]).map_err(|e| format!("OS random source failed: {e}"))?;
    let sk = SigningKey::from_bytes(&bytes);
    let mut opts = OpenOptions::new(); opts.write(true).create_new(true);
    #[cfg(unix)] { use std::os::unix::fs::OpenOptionsExt; opts.mode(0o600); }
    let mut file = opts.open(path)?;
    let secret = Zeroizing::new(B64.encode(&bytes[..]));
    if let Err(e) = file.write_all(secret.as_bytes()).and_then(|_| file.write_all(b"\n")).and_then(|_| file.sync_all()) {
        // Do not delete or overwrite paths on failure; owner should inspect incomplete file.
        return Err(format!("key file write failed; inspect incomplete file securely: {e}").into());
    }
    println!("{}", B64.encode(sk.verifying_key().to_bytes())); Ok(())
}
fn run() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [cmd, path] if cmd == "keygen" => keygen(Path::new(path)),
        [cmd, path] if cmd == "public-key" => { println!("{}", B64.encode(read_key(Path::new(path))?.verifying_key().to_bytes())); Ok(()) },
        [cmd, path, kid, claims_path] if cmd == "issue" => {
            let mut bytes = Vec::new(); fs::File::open(claims_path)?.take(65_537).read_to_end(&mut bytes)?;
            if bytes.len() > 65_536 { return Err("claims file too large".into()); }
            let claims: Claims = serde_json::from_slice(&bytes)?;
            let token = licensekit_core::issue(kid, &read_key(Path::new(path))?, &claims)?;
            println!("{token}"); Ok(())
        },
        _ => Err("usage: licensekit-issuer keygen PRIVATE_FILE | public-key PRIVATE_FILE | issue PRIVATE_FILE KEY_ID CLAIMS_JSON".into()),
    }
}
fn main() { if let Err(e) = run() { eprintln!("issuer: {e}"); std::process::exit(1); } }
