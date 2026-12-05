// Development consumer: stdin must be a request assembled by a trusted host.
use std::io::Read;
fn main() {
    let mut bytes=Vec::new();
    if std::io::stdin().take((licensekit_core::MAX_REQUEST+1) as u64).read_to_end(&mut bytes).is_err() { std::process::exit(1); }
    let s=licensekit_core::verify_json(&bytes);
    println!("{}",s as i32);
    if s!=licensekit_core::Status::Valid { std::process::exit(1); }
}
