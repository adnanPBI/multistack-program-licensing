// Independent Node Ed25519 oracle ONLY for orchestration tests when Rust WASM is absent.
// Set LK_WASM to generated Node WASM JS path to test actual Rust decisions instead.
import assert from 'node:assert/strict';
import {test} from 'node:test';
import {createPublicKey,verify as verifySignature,randomBytes} from 'node:crypto';
import {createRequire} from 'node:module';
import {ManagedClient,HttpTransport,MemoryStore,LicenseError,Status} from '../../bindings/javascript/index.js';
const require=createRequire(import.meta.url);
const conf=JSON.parse(process.env.LK_TEST_CONFIG);
const keys=[conf.key]; const transport=new HttpTransport(conf.base,{allowLoopbackHttp:true});
function oracle(){return {abi_version:()=>1,verify_json:(bytes,now)=>{
  try{const r=JSON.parse(Buffer.from(bytes));const [prefix,kid,payload,sig]=r.token.split('.');const key=r.trusted_keys.find(x=>x.kid===kid);if(!key)return 3;if(prefix!=='LK1')return 2;
    const p=createPublicKey({key:Buffer.concat([Buffer.from('302a300506032b6570032100','hex'),Buffer.from(key.public_key,'base64url')]),type:'spki',format:'der'});
    if(!verifySignature(null,Buffer.from(`LicenseKit/v1\0${kid}.${payload}`),p,Buffer.from(sig,'base64url')))return 4;
    const c=JSON.parse(Buffer.from(payload,'base64url'));if(c.product!==r.product)return 5;if(!c.device_id||c.device_id!==r.device_id)return 6;if(!c.expires_at||c.expires_at-c.issued_at>r.lease_max_seconds)return 2;
    if(r.last_seen_unix-now>120)return 11;const t=Math.max(now,r.last_seen_unix??0);if(t<c.not_before)return 7;if(t>=c.expires_at)return 8;if(r.feature&&!c.features.includes(r.feature))return 9;return 0;
  }catch{return 2;}}};}
const wasm=process.env.LK_WASM?require(process.env.LK_WASM):oracle();
console.log('Verifier under test:',process.env.LK_WASM?'actual Rust WASM':'independent Node cryptographic oracle (not Rust)');
async function admin(route,body){const r=await fetch(`${conf.base}/v1/admin/${route}`,{method:'POST',headers:{'Content-Type':'application/json',Authorization:`Bearer ${conf.admin}`},body:JSON.stringify(body)});assert.equal(r.status,200);return r.json();}
const create=()=>admin('licenses',{product:'com.example',tier:'pro',features:['export'],seat_limit:1,expires_at:null});
const client=(store=new MemoryStore(),t=transport,clock=()=>Math.floor(Date.now()/1000))=>new ManagedClient({wasm,product:'com.example',trustedKeys:keys,leaseMaxSeconds:60,store,transport:t,clock});
const transient=()=>new LicenseError('network','transient');
test('activate, feature deny, restart, refresh, offline expiry, release',async()=>{
  const l=await create(),store=new MemoryStore();const c=client(store);assert.equal(await c.check(),2);const a=await c.activate(l.activation_code);assert.equal(a.licenseId,l.license_id);assert.equal(await c.check('export'),0);assert.equal(await c.check('missing'),9);
  const restarted=client(store);assert.equal(await restarted.check(),0);assert.equal((await restarted.refresh()).licenseId,l.license_id);
  const disconnected=client(store,{post:async()=>{throw transient()}});assert.deepEqual(await disconnected.refresh(),{offline:true});assert.equal(await disconnected.check(),0);
  const expired=client(store,transport,()=>a.expiresAt+2);assert.equal(await expired.check(),8);
  assert.deepEqual(await restarted.deactivate(),{released:true});assert.equal(await restarted.check(),2);
});
test('activation response loss: retry same credential, no additional seat',async()=>{
  const l=await create(),store=new MemoryStore();let lost=false;
  const flaky={post:async(route,b)=>{const result=await transport.post(route,b);if(!lost){lost=true;throw transient();}return result;}};
  const a=client(store,flaky);await assert.rejects(a.activate(l.activation_code));assert.equal(await a.check(),2);
  const pending=await store.load();assert.equal(pending.phase,'activating');const retry=client(store);await retry.activate();const active=await store.load();assert.equal(active.device_id,pending.device_id);assert.equal(active.device_secret,pending.device_secret);assert.ok(!('activation_code'in active));
  const devices=await admin('devices',{license_id:l.license_id});assert.equal(devices.devices.length,1);
});
test('revocation is durable; transient error cannot restore old grant',async()=>{
  const l=await create(),store=new MemoryStore(),a=client(store);await a.activate(l.activation_code);await admin('revoke',{license_id:l.license_id});await assert.rejects(a.refresh());assert.equal(await a.check(),2);
  const b=client(store,{post:async()=>{throw transient()}});await assert.rejects(b.refresh());assert.equal(await b.check(),2);
});
test('failed persistence after server activation cannot grant; recovery is same seat',async()=>{
  const l=await create();const backing=new MemoryStore();let fail=true;const store={load:()=>backing.load(),save:async v=>{if(v.phase==='active'&&fail)throw Error('disk');return backing.save(v);}};
  const a=client(store);await assert.rejects(a.activate(l.activation_code));assert.equal(await a.check(),99);assert.equal((await backing.load()).phase,'activating');fail=false;
  const b=client(store);await b.activate();assert.equal(await b.check(),0);assert.equal((await admin('devices',{license_id:l.license_id})).devices.length,1);
});
test('failed denial save: restart does not regain old lease if offline',async()=>{
  const l=await create();const backing=new MemoryStore();let fail=false;const store={load:()=>backing.load(),save:async v=>{if(v.phase==='blocked'&&fail)throw Error('disk');return backing.save(v);}};
  const a=client(store);await a.activate(l.activation_code);await admin('revoke',{license_id:l.license_id});fail=true;await assert.rejects(a.refresh());assert.equal((await backing.load()).phase,'refreshing');
  const b=client(store,{post:async()=>{throw transient()}});await assert.rejects(b.refresh());assert.notEqual(await b.check(),0);
});
test('release response loss: durable deny marker and idempotent retry',async()=>{
  const l=await create(),store=new MemoryStore(),a=client(store);await a.activate(l.activation_code);
  const flaky=client(store,{post:async(route,b)=>{await transport.post(route,b);throw transient();}});await assert.rejects(flaky.deactivate());assert.equal((await store.load()).phase,'releasing');assert.equal(await flaky.check(),2);assert.deepEqual(await client(store).deactivate(),{released:true});
});
test('rollback and corrupt store fail closed',async()=>{
  const l=await create(),store=new MemoryStore();await client(store).activate(l.activation_code);assert.notEqual(await client(store,transport,()=>Math.floor(Date.now()/1000)-600).check(),0);
  await store.save({version:42});assert.equal(await client(store).check(),99);
});
test('key pins and product scope; wrong signer cannot grant',async()=>{
  const l=await create(),store=new MemoryStore();const c=new ManagedClient({wasm,product:'com.example',trustedKeys:[{kid:conf.key.kid,public_key:randomBytes(32).toString('base64url')}],leaseMaxSeconds:60,store,transport});await assert.rejects(c.activate(l.activation_code));assert.equal(await c.check(),2);
});
