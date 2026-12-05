//! Synchronous, host-driven managed lifecycle. The host owns exclusive record access,
//! durable secure persistence, TLS transport and random installation identity.
use super::{verify_at, unix_now, Request, Status, TrustedKey, MAX_REQUEST, MAX_TOKEN};
use serde::Deserialize;
use serde_json::{json, Value};

const LIMIT: usize = 262144;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Command { op: String, product: String, trusted_keys: Vec<TrustedKey>, lease_max_seconds: i64, activation_code: Option<String>, feature: Option<String> }
fn id(x: &str) -> bool { !x.is_empty() && x.len() <= 128 && x.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.:".contains(&b)) }
fn secret(x: &str) -> bool { x.len()==43 && x.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b)) }
fn s<'a>(v:&'a Value,k:&str)->Result<&'a str,Status>{v.get(k).and_then(Value::as_str).ok_or(Status::InvalidInput)}
fn time(v:&Value,k:&str)->Result<i64,Status>{v.get(k).and_then(Value::as_i64).filter(|n|(0..=253402300799).contains(n)).ok_or(Status::ClockInvalid)}
fn exchange(f:&mut impl FnMut(&[u8])->Option<Vec<u8>>, v:Value)->Result<Value,Status>{
    let req=serde_json::to_vec(&v).map_err(|_|Status::Internal)?;
    if req.len()>LIMIT{return Err(Status::InvalidInput)}
    let r=f(&req).ok_or(Status::Internal)?;
    if r.is_empty() || r.len()>LIMIT{return Err(Status::Internal)}
    serde_json::from_slice(&r).map_err(|_|Status::Internal)
}
fn save(f:&mut impl FnMut(&[u8])->Option<Vec<u8>>, state:&Value)->Result<(),Status>{
    if exchange(f,json!({"kind":"save","state":state}))?.get("ok").and_then(Value::as_bool)==Some(true){Ok(())}else{Err(Status::Internal)}
}
fn empty(c:&Command,seen:i64)->Value{json!({"version":1,"product":c.product,"phase":"empty","last_seen_unix":seen})}
fn now(st:&Value)->Result<i64,Status>{let n=unix_now()?;if time(st,"last_seen_unix")?.saturating_sub(n)>120{Err(Status::ClockRollback)}else{Ok(n)}}
fn validate_state(c:&Command,st:&Value)->Result<(),Status>{
    if st.get("version").and_then(Value::as_u64)!=Some(1)||s(st,"product")?!=c.product{return Err(Status::InvalidInput)}
    time(st,"last_seen_unix")?;
    let phase=s(st,"phase")?;
    if phase=="empty"{return Ok(())}
    if !["activating","active","refreshing","blocked","releasing"].contains(&phase)||!id(s(st,"device_id")?)||!secret(s(st,"device_secret")?){return Err(Status::InvalidInput)}
    if phase=="activating"{if !secret(s(st,"activation_code")?){return Err(Status::InvalidInput)}}else if !id(s(st,"license_id")?){return Err(Status::InvalidInput)}
    if phase=="active"{let token=s(st,"token")?;if token.is_empty()||token.len()>MAX_TOKEN{return Err(Status::InvalidToken)}}
    Ok(())
}
fn verified(c:&Command,st:&Value,feature:Option<String>)->Result<super::Claims,Status>{
    let r=Request{token:s(st,"token")?.into(),trusted_keys:c.trusted_keys.clone(),product:c.product.clone(),device_id:Some(s(st,"device_id")?.into()),feature,last_seen_unix:Some(time(st,"last_seen_unix")?),lease_max_seconds:Some(c.lease_max_seconds)};
    let claims=verify_at(&r,now(st)?)?;
    if claims.license_id!=s(st,"license_id")?{return Err(Status::InvalidToken)}
    Ok(claims)
}
fn auth(c:&Command,st:&Value)->Value{json!({"product":c.product,"license_id":st["license_id"],"device_id":st["device_id"],"device_secret":st["device_secret"]})}
fn commit(c:&Command,f:&mut impl FnMut(&[u8])->Option<Vec<u8>>,st:&Value,data:&Value)->Result<(),Status>{
    let license=s(data,"license_id")?;if !id(license)||st.get("license_id").and_then(Value::as_str).is_some_and(|x|x!=license){return Err(Status::InvalidToken)}
    let token=s(data,"token")?;if token.len()>MAX_TOKEN{return Err(Status::InvalidToken)}
    let mut next=json!({"version":1,"product":c.product,"phase":"active","last_seen_unix":time(st,"last_seen_unix")?.max(now(st)?),"device_id":st["device_id"],"device_secret":st["device_secret"],"license_id":license,"token":token});
    let claims=verified(c,&next,None)?;
    if claims.expires_at!=Some(time(data,"expires_at")?)||claims.issued_at!=time(data,"server_time")?{return Err(Status::InvalidToken)}
    next["last_seen_unix"]=json!(time(&next,"last_seen_unix")?.max(claims.issued_at));
    save(f,&next)?;verified(c,&next,None)?;Ok(())
}
fn run(c:Command, f:&mut impl FnMut(&[u8])->Option<Vec<u8>>)->Result<(),Status>{
    if !id(&c.product)||!(60..=86400).contains(&c.lease_max_seconds)||c.trusted_keys.is_empty()||c.trusted_keys.len()>16{return Err(Status::InvalidInput)}
    let mut seen=std::collections::HashSet::new();
    for k in &c.trusted_keys { if !super::id(&k.kid)||!seen.insert(&k.kid){return Err(Status::InvalidInput)} super::key(&k.public_key)?; }
    let loaded=exchange(f,json!({"kind":"load"}))?;
    if loaded.get("ok").and_then(Value::as_bool)!=Some(true){return Err(Status::Internal)}
    let state=loaded.get("state").ok_or(Status::Internal)?;
    let mut st=if state.is_null(){empty(&c,0)}else{state.clone()};validate_state(&c,&st)?;
    let phase=s(&st,"phase")?.to_owned();let current=now(&st)?;
    match c.op.as_str(){
        "check"=>{if phase!="active"{return Err(Status::InvalidToken)}verified(&c,&st,c.feature.clone())?;st["last_seen_unix"]=json!(time(&st,"last_seen_unix")?.max(current));save(f,&st)?;verified(&c,&st,c.feature.clone())?;Ok(())},
        "activate"=>{
            if phase=="empty"{
                let code=c.activation_code.as_deref().filter(|x|secret(x)).ok_or(Status::InvalidInput)?;
                let ident=exchange(f,json!({"kind":"identity"}))?;
                if ident.get("ok").and_then(Value::as_bool)!=Some(true)||!id(s(&ident,"device_id")?)||!secret(s(&ident,"device_secret")?){return Err(Status::InvalidInput)}
                st=json!({"version":1,"product":c.product,"phase":"activating","last_seen_unix":time(&st,"last_seen_unix")?.max(current),"device_id":ident["device_id"],"device_secret":ident["device_secret"],"activation_code":code});save(f,&st)?;
            }else if phase!="activating"||c.activation_code.as_deref().is_some_and(|x|Some(x)!=st["activation_code"].as_str()){return Err(Status::InvalidInput)}
            let r=exchange(f,json!({"kind":"post","route":"activate","body":{"product":c.product,"activation_code":st["activation_code"],"device_id":st["device_id"],"device_secret":st["device_secret"]}}))?;
            if r.get("ok").and_then(Value::as_bool)!=Some(true){return Err(Status::Internal)}commit(&c,f,&st,&r["data"])
        },
        "refresh"=>{
            if !["active","refreshing","blocked"].contains(&phase.as_str()){return Err(Status::InvalidToken)}
            let old=st.clone();st["phase"]=json!("refreshing");st["last_seen_unix"]=json!(time(&st,"last_seen_unix")?.max(current));save(f,&st)?;
            let r=exchange(f,json!({"kind":"post","route":"refresh","body":auth(&c,&st)}))?;
            if r.get("ok").and_then(Value::as_bool)==Some(true){return commit(&c,f,&st,&r["data"])}
            if r.get("transient").and_then(Value::as_bool)==Some(true)&&phase=="active"{
                let mut next=old;next["last_seen_unix"]=st["last_seen_unix"].clone();verified(&c,&next,None)?;save(f,&next)?;verified(&c,&next,None)?;return Ok(())
            }
            st["phase"]=json!("blocked");st.as_object_mut().ok_or(Status::Internal)?.remove("token");save(f,&st)?;Err(Status::InvalidToken)
        },
        "deactivate"=>{
            if phase=="empty"{return Ok(())}if phase=="activating"{return Err(Status::InvalidInput)}
            st["phase"]=json!("releasing");st.as_object_mut().ok_or(Status::Internal)?.remove("token");save(f,&st)?;
            let r=exchange(f,json!({"kind":"post","route":"deactivate","body":auth(&c,&st)}))?;
            if r.get("ok").and_then(Value::as_bool)!=Some(true)||r["data"]["released"].as_bool()!=Some(true){return Err(Status::Internal)}save(f,&empty(&c,time(&st,"last_seen_unix")?.max(current)))
        },_=>Err(Status::InvalidInput)
    }
}
/// Callback JSON is confidential. The callback must not log or retain credentials.
/// No nested/reentrant calls, and one exclusive host lock per storage namespace.
pub fn execute_json(bytes:&[u8],mut exchange:impl FnMut(&[u8])->Option<Vec<u8>>)->Status{
    if bytes.is_empty()||bytes.len()>MAX_REQUEST{return Status::InvalidInput}
    let c:Command=match serde_json::from_slice(bytes){Ok(c)=>c,Err(_)=>return Status::InvalidInput};
    match run(c,&mut exchange){Ok(())=>Status::Valid,Err(e)=>e}
}
