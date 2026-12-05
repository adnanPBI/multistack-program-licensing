export enum Status {
  Valid=0, InvalidInput=1, InvalidToken=2, UnknownKey=3, InvalidSignature=4,
  WrongProduct=5, WrongDevice=6, NotYetValid=7, Expired=8, FeatureDenied=9,
  ClockInvalid=10, ClockRollback=11, UnsupportedSchema=12, Internal=99
}
export interface TrustedKey { kid: string; public_key: string }
export interface LicenseRequest {
  token: string; trusted_keys: readonly TrustedKey[]; product: string;
  device_id?: string | null; feature?: string | null; last_seen_unix?: number | null; lease_max_seconds?: number | null;
}
// Pass the initialized wasm-bindgen exports. Keep your product/key pins in app code.
export interface WasmLicenseKit { abi_version(): number; verify_json(request: Uint8Array, nowUnix: number): number }
export function check(wasm: WasmLicenseKit, request: LicenseRequest): Status {
  try {
    if(wasm.abi_version()!==1) return Status.Internal;
    const bytes=new TextEncoder().encode(JSON.stringify(request));
    if(bytes.length>131072) return Status.InvalidInput;
    const n=wasm.verify_json(bytes,Math.floor(Date.now()/1000));
    return Number.isInteger(n)&&n>=0&&n<=12 ? n as Status : Status.Internal;
  } catch { return Status.Internal; }
}
