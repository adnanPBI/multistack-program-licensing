/** Rust WASM is the sole production entitlement verifier. Store credentials only in a host secure store. */
export const Status=Object.freeze({Valid:0,InvalidInput:1,InvalidToken:2,UnknownKey:3,InvalidSignature:4,WrongProduct:5,WrongDevice:6,NotYetValid:7,Expired:8,FeatureDenied:9,ClockInvalid:10,ClockRollback:11,UnsupportedSchema:12,Internal:99});
const MAX_TIME=253402300799;
const id=x=>typeof x==='string' && /^[A-Za-z0-9_.:-]{1,128}$/.test(x);
const credential=x=>typeof x==='string' && /^[A-Za-z0-9_-]{43}$/.test(x);
const timeOk=x=>Number.isSafeInteger(x)&&x>=0&&x<=MAX_TIME;
const clone=x=>JSON.parse(JSON.stringify(x));
const base64url=bytes=>btoa(String.fromCharCode(...bytes)).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'');
function newSecret(){return base64url(globalThis.crypto.getRandomValues(new Uint8Array(32)));}
function signedClaims(token){
  // Used only AFTER the Rust verifier accepts the token. Never use decoded claims alone for access.
  const parts=token.split('.');
  return JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(Uint8Array.from(atob(parts[2].replaceAll('-','+').replaceAll('_','/')),c=>c.charCodeAt(0))));
}
export function verify(wasm,request,now=Math.floor(Date.now()/1000)){
  try{
    if(wasm.abi_version()!==1||!timeOk(now))return Status.Internal;
    const bytes=new TextEncoder().encode(JSON.stringify(request));
    if(bytes.length>131072)return Status.InvalidInput;
    const n=wasm.verify_json(bytes,now);
    return Number.isInteger(n)&&n>=0&&n<=12?n:Status.Internal;
  }catch{return Status.Internal;}
}
export class LicenseError extends Error{
  constructor(message,kind='local'){super(message);this.name='LicenseError';this.kind=kind;}
}
export class HttpTransport{
  constructor(base,{fetchImpl=globalThis.fetch,timeoutMs=10000,allowLoopbackHttp=false}={}){
    const u=new URL(base);
    if(u.username||u.password||u.search||u.hash||!(u.protocol==='https:'||(allowLoopbackHttp&&u.protocol==='http:'&&['127.0.0.1','localhost','[::1]'].includes(u.hostname)))) throw new LicenseError('HTTPS required');
    this.base=u.href.replace(/\/$/,'');this.fetch=fetchImpl;this.timeout=timeoutMs;
  }
  async post(route,body){
    if(!['activate','refresh','deactivate'].includes(route))throw new LicenseError('invalid route');
    let response;
    try{response=await this.fetch(`${this.base}/v1/${route}`,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body),signal:AbortSignal.timeout(this.timeout),redirect:'error',cache:'no-store',credentials:'omit'});}catch{throw new LicenseError('transport unavailable','transient');}
    if(!response.ok){throw new LicenseError(`server denied request (${response.status})`,response.status===408||response.status===429||response.status>=500?'transient':'denied');}
    try{
      const len=response.headers.get('content-length');if(len!==null&&Number(len)>131072)throw Error();
      const reader=response.body.getReader();const chunks=[];let total=0;
      try{for(;;){const {done,value}=await reader.read();if(done)break;total+=value.length;if(total>131072){await reader.cancel();throw Error();}chunks.push(value);}}finally{reader.releaseLock();}
      const bytes=new Uint8Array(total);let at=0;for(const c of chunks){bytes.set(c,at);at+=c.length;}
      return JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes));
    }catch{throw new LicenseError('malformed server response','transient');}
  }
}
export class MemoryStore{
  // Session-only store. Not secure persistence; page reload loses activation recovery state.
  #value=null;async load(){return this.#value===null?null:clone(this.#value);}async save(v){this.#value=clone(v);}
}
export class ManagedClient{
  #tail=Promise.resolve();#failed=false;
  constructor({wasm,product,trustedKeys,leaseMaxSeconds=3600,store,transport,clock=()=>Math.floor(Date.now()/1000)}){
    if(!id(product)||!Array.isArray(trustedKeys)||!trustedKeys.length||!Number.isInteger(leaseMaxSeconds)||leaseMaxSeconds<60||leaseMaxSeconds>86400||!store||!transport)throw new LicenseError('invalid application policy');
    this.wasm=wasm;this.product=product;this.keys=Object.freeze(clone(trustedKeys).map(Object.freeze));this.max=leaseMaxSeconds;this.store=store;this.transport=transport;this.clock=clock;
  }
  #run(fn){const p=this.#tail.then(fn);this.#tail=p.catch(()=>{});return p;}
  async #load(){
    let s;try{s=await this.store.load();}catch{this.#failed=true;throw new LicenseError('storage unavailable');}
    if(s===null)return {version:1,product:this.product,phase:'empty',last_seen_unix:0};
    const valid=s&&s.version===1&&s.product===this.product&&timeOk(s.last_seen_unix)&&['empty','activating','active','refreshing','blocked','releasing'].includes(s.phase);
    if(!valid||(s.phase!=='empty'&&(!id(s.device_id)||!credential(s.device_secret)))||(s.phase==='activating'&&!credential(s.activation_code))||(['active','refreshing','blocked','releasing'].includes(s.phase)&&!id(s.license_id))||((s.phase==='active'||(s.phase==='refreshing'&&s.fallback===true))&&!(typeof s.token==='string'&&s.token.length>0&&s.token.length<=65536))){this.#failed=true;throw new LicenseError('invalid persisted state');}
    return s;
  }
  async #save(s){try{await this.store.save(clone(s));}catch{this.#failed=true;throw new LicenseError('durable save failed');}}
  #now(s){const now=this.clock();if(!timeOk(now)||s.last_seen_unix-now>120)throw new LicenseError('clock invalid or rolled back');return now;}
  #request(s,feature=null){return {token:s.token,trusted_keys:this.keys,product:this.product,device_id:s.device_id,feature,last_seen_unix:s.last_seen_unix,lease_max_seconds:this.max};}
  #auth(s){return {license_id:s.license_id,product:this.product,device_id:s.device_id,device_secret:s.device_secret};}
  async #commit(s,response,now){
    if(!response||!id(response.license_id)||typeof response.token!=='string'||response.token.length>65536)throw new LicenseError('invalid lease');
    const next={version:1,product:this.product,phase:'active',device_id:s.device_id,device_secret:s.device_secret,license_id:response.license_id,token:response.token,last_seen_unix:Math.max(s.last_seen_unix,now)};
    const checkedAt=this.#now(next); // do not grant a lease which expired during HTTP or storage
    if(verify(this.wasm,this.#request(next),checkedAt)!==Status.Valid)throw new LicenseError('lease verification failed');
    const c=signedClaims(next.token);
    if(c.license_id!==next.license_id||(s.license_id&&s.license_id!==next.license_id)||c.expires_at!==response.expires_at||c.issued_at!==response.server_time)throw new LicenseError('lease identity mismatch');
    next.last_seen_unix=Math.max(next.last_seen_unix,checkedAt,c.issued_at);
    await this.#save(next);this.#failed=false;
    if(verify(this.wasm,this.#request(next),this.#now(next))!==Status.Valid)throw new LicenseError('lease expired while saving');
    return {licenseId:next.license_id,expiresAt:c.expires_at};
  }
  activate(code){return this.#run(async()=>{
    let s=await this.#load();const now=this.#now(s);
    if(s.phase==='empty'){
      if(!credential(code))throw new LicenseError('invalid activation code');
      s={...s,phase:'activating',device_id:globalThis.crypto.randomUUID(),device_secret:newSecret(),activation_code:code,last_seen_unix:Math.max(now,s.last_seen_unix)};
      await this.#save(s); // before any network effect
    }else if(s.phase!=='activating'||(code!==undefined&&code!==s.activation_code))throw new LicenseError('existing activation must be recovered or released');
    const r=await this.transport.post('activate',{activation_code:s.activation_code,product:this.product,device_id:s.device_id,device_secret:s.device_secret});
    return this.#commit(s,r,now);
  });}
  refresh(){return this.#run(async()=>{
    let s=await this.#load();const now=this.#now(s);
    if(!['active','refreshing','blocked'].includes(s.phase))throw new LicenseError('no activation to refresh');
    // Keep a durable deny marker before contacting the service. Blocked records never regain old leases.
    const old=s; const canFallback=s.phase==='active';
    s={...s,phase:'refreshing',fallback:canFallback,last_seen_unix:Math.max(s.last_seen_unix,now)};
    if(!s.token)s.token='';await this.#save(s);
    let r;try{r=await this.transport.post('refresh',this.#auth(s));}catch(e){
      if(e.kind==='transient'&&canFallback){const next={...old,phase:'active',last_seen_unix:s.last_seen_unix};delete next.fallback;await this.#save(next);this.#failed=false;return {offline:true};}
      if(e.kind==='denied'){const blocked={...s,phase:'blocked'};delete blocked.token;delete blocked.fallback;await this.#save(blocked);this.#failed=false;}
      throw e;
    }
    return this.#commit(s,r,now);
  });}
  deactivate(){return this.#run(async()=>{
    let s=await this.#load();if(s.phase==='empty')return {released:true};
    if(s.phase==='activating')throw new LicenseError('recover activation before release');
    s={...s,phase:'releasing'};delete s.token;delete s.fallback;await this.#save(s);
    const r=await this.transport.post('deactivate',this.#auth(s));if(r?.released!==true)throw new LicenseError('release not confirmed');
    await this.#save({version:1,product:this.product,phase:'empty',last_seen_unix:s.last_seen_unix});this.#failed=false;return r;
  });}
  check(feature=null){return this.#run(async()=>{
    if(this.#failed)return Status.Internal;
    try{
      const s=await this.#load();if(s.phase!=='active')return Status.InvalidToken;
      const now=this.#now(s);const result=verify(this.wasm,this.#request(s,feature),now);
      if(result!==Status.Valid)return result;
      s.last_seen_unix=Math.max(now,s.last_seen_unix);await this.#save(s);
      return verify(this.wasm,this.#request(s,feature),this.#now(s)); // persistence may cross expiration
    }catch{return Status.Internal;}
  });}
}
