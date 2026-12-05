// Add licensekit-core as a path or pinned Git dependency in your Rust app.
use licensekit_core::{Request, TrustedKey, verify};
fn main() {
    // These demo pins are for the TEST FIXTURE only. Never trust this key in production.
    let token = std::fs::read_to_string("license.lk").expect("license missing");
    let public = include_str!("../tests/fixture-public.txt").trim();
    let request = Request { token:token.trim().into(), trusted_keys:vec![TrustedKey{kid:"test-1".into(),public_key:public.into()}],
      product:"com.digitavision.example".into(),device_id:Some("installation-001".into()),feature:Some("export".into()),last_seen_unix:None };
    match verify(&request) { Ok(claims)=>println!("Licensed: {}",claims.tier), Err(status)=>{eprintln!("Access denied: {status}");std::process::exit(1);} }
}
