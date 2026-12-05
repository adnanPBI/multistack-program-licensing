using System;
using System.Runtime.InteropServices;
using System.Text.Json;
namespace LicenseKitSdk;
public enum Status : int {
    Valid=0, InvalidInput=1, InvalidToken=2, UnknownKey=3, InvalidSignature=4,
    WrongProduct=5, WrongDevice=6, NotYetValid=7, Expired=8, FeatureDenied=9,
    ClockInvalid=10, ClockRollback=11, UnsupportedSchema=12, Internal=99
}
public sealed record TrustedKey(string kid, string public_key);
public static class LicenseKit {
    // The host must ship its native library in a trusted application directory.
    [DllImport("licensekit", CallingConvention=CallingConvention.Cdecl, ExactSpelling=true)]
    private static extern uint lk_abi_version();
    [DllImport("licensekit", CallingConvention=CallingConvention.Cdecl, ExactSpelling=true)]
    private static extern int lk_verify_json([In] byte[] request, UIntPtr length);
    public static Status Check(string token, TrustedKey[] trustedKeys, string product,
                               string? deviceId=null, string? feature=null, long? lastSeenUnix=null, long? leaseMaxSeconds=null) {
        try {
            if (lk_abi_version()!=1) return Status.Internal;
            byte[] bytes=JsonSerializer.SerializeToUtf8Bytes(new { token, trusted_keys=trustedKeys,
                product, device_id=deviceId, feature, last_seen_unix=lastSeenUnix, lease_max_seconds=leaseMaxSeconds });
            if(bytes.Length>131072) return Status.InvalidInput;
            int n=lk_verify_json(bytes, (UIntPtr)(uint)bytes.Length);
            return Enum.IsDefined(typeof(Status), n) ? (Status)n : Status.Internal;
        } catch (DllNotFoundException) { return Status.Internal; }
          catch (EntryPointNotFoundException) { return Status.Internal; }
          catch (BadImageFormatException) { return Status.Internal; }
    }
}
