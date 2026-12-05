using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
namespace LicenseKitSdk;
// Host must provision a current-user-only directory/ACL. One writer per path.
public sealed class WindowsDpapiStore {
    readonly string path; readonly byte[] entropy;
    public WindowsDpapiStore(string absolutePath,string productNamespace) {
        if(!OperatingSystem.IsWindows() || !Path.IsPathFullyQualified(absolutePath))throw new PlatformNotSupportedException();
        path=absolutePath; entropy=SHA256.HashData(Encoding.UTF8.GetBytes("LicenseKit/v2/"+productNamespace));
    }
    public byte[]? Load(){
        byte[] encrypted;
        try{using var file=File.OpenRead(path);if(file.Length<=0||file.Length>262144)throw new InvalidDataException();encrypted=new byte[(int)file.Length];file.ReadExactly(encrypted);}catch(FileNotFoundException){return null;}catch(DirectoryNotFoundException){return null;}
        var data=ProtectedData.Unprotect(encrypted,entropy,DataProtectionScope.CurrentUser);
        if(data.Length<=0||data.Length>131072)throw new InvalidDataException(); return data;
    }
    public void Save(byte[] data){
        if(data.Length<=0||data.Length>131072)throw new InvalidDataException();
        var encrypted=ProtectedData.Protect(data,entropy,DataProtectionScope.CurrentUser);
        string tmp=path+"."+Guid.NewGuid().ToString("N")+".tmp";bool owned=false;
        try{using(var f=new FileStream(tmp,FileMode.CreateNew,FileAccess.Write,FileShare.None)){owned=true;f.Write(encrypted);f.Flush(true);}File.Move(tmp,path,true);owned=false;}
        finally{if(owned)File.Delete(tmp);}
    }
}
