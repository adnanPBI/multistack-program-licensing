using System;
using System.Runtime.InteropServices;
using System.Text.Json;
namespace LicenseKitSdk;
// The callback supplies JSON effects; the host owns one exclusive storage namespace.
public sealed class ManagedLicense {
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate UIntPtr Exchange(IntPtr ctx,IntPtr req,UIntPtr len,IntPtr reply,UIntPtr cap);
    [DllImport("licensekit",CallingConvention=CallingConvention.Cdecl,ExactSpelling=true)]
    private static extern uint lk_managed_version();
    [DllImport("licensekit",CallingConvention=CallingConvention.Cdecl,ExactSpelling=true)]
    private static extern int lk_managed_execute(byte[] data,UIntPtr len,Exchange cb,IntPtr ctx);
    private readonly object gate=new();
    private readonly Func<JsonElement,object> effects;
    private readonly string product;
    private readonly TrustedKey[] keys;
    private readonly long maxSeconds;
    public ManagedLicense(string product,TrustedKey[] keys,Func<JsonElement,object> effects,long maxSeconds=3600){
        this.product=product;this.keys=(TrustedKey[])keys.Clone();this.effects=effects;this.maxSeconds=maxSeconds;
    }
    public Status Execute(string op,string? activationCode=null,string? feature=null){lock(gate){try{
        if(lk_managed_version()!=1)return Status.Internal;
        Exchange cb=(_,req,n,reply,cap)=>{try{
            if(n.ToUInt64()>262144)return UIntPtr.Zero;
            var bytes=new byte[(int)n.ToUInt64()];Marshal.Copy(req,bytes,0,bytes.Length);
            using var d=JsonDocument.Parse(bytes);var response=JsonSerializer.SerializeToUtf8Bytes(effects(d.RootElement));
            if((ulong)response.Length>cap.ToUInt64())return UIntPtr.Zero;
            Marshal.Copy(response,0,reply,response.Length);return (UIntPtr)(uint)response.Length;
        }catch{return UIntPtr.Zero;}};
        var data=JsonSerializer.SerializeToUtf8Bytes(new{op,product,trusted_keys=keys,lease_max_seconds=maxSeconds,activation_code=activationCode,feature});
        int result=lk_managed_execute(data,(UIntPtr)(uint)data.Length,cb,IntPtr.Zero);GC.KeepAlive(cb);
        return Enum.IsDefined(typeof(Status),result)?(Status)result:Status.Internal;
    }catch{return Status.Internal;}}}
}
