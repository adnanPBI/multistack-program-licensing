package com.licensekit.sdk
fun interface HostEffect { fun exchange(request: ByteArray): ByteArray? }
class ManagedLicense(private val effect:HostEffect) {
    private val loaded=try{System.loadLibrary("licensekit_jni");nativeManagedVersion()==1}catch(_:LinkageError){false}
    private external fun nativeManagedVersion():Int
    private external fun nativeExecute(request:ByteArray,effect:HostEffect):Int
    @Synchronized fun execute(request:ByteArray):Int{
        if(!loaded||request.size>131072)return 99
        return try{nativeExecute(request,effect).let{if(it in 0..12)it else 99}}catch(_:Exception){99}catch(_:LinkageError){99}
    }
}
