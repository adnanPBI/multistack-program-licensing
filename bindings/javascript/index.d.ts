export const Status: Readonly<Record<string,number>>;
export interface Wasm {abi_version():number;verify_json(bytes:Uint8Array,now:number):number}
export interface TrustedKey {kid:string;public_key:string}
export interface Store {load():Promise<unknown|null>;save(value:unknown):Promise<void>}
export interface Transport {post(route:'activate'|'refresh'|'deactivate',body:unknown):Promise<any>}
export function verify(wasm:Wasm,request:unknown,now?:number):number;
export class LicenseError extends Error {kind:string}
export class HttpTransport implements Transport {constructor(base:string,options?:{fetchImpl?:typeof fetch;timeoutMs?:number;allowLoopbackHttp?:boolean});post(route:'activate'|'refresh'|'deactivate',body:unknown):Promise<any>}
export class MemoryStore implements Store {load():Promise<unknown|null>;save(value:unknown):Promise<void>}
export class ManagedClient {constructor(options:{wasm:Wasm;product:string;trustedKeys:TrustedKey[];leaseMaxSeconds?:number;store:Store;transport:Transport;clock?:()=>number});activate(code?:string):Promise<{licenseId:string;expiresAt:number}>;refresh():Promise<{licenseId:string;expiresAt:number}|{offline:true}>;deactivate():Promise<{released:true}>;check(feature?:string|null):Promise<number>}
