package com.licensekit.sdk

// The app should create its policy with a JSON serializer (e.g. kotlinx.serialization).
// Android packages both liblicensekit.so and liblicensekit_jni.so per ABI.
object LicenseKit {
    private val loaded = try { System.loadLibrary("licensekit_jni"); nativeAbiVersion()==1 } catch (_: LinkageError) { false }
    @JvmStatic private external fun nativeAbiVersion(): Int
    @JvmStatic private external fun nativeVerify(request: ByteArray): Int
    fun check(requestJson: String): Int {
        if (!loaded) return 99
        val bytes=requestJson.toByteArray(Charsets.UTF_8)
        if (bytes.size>131072) return 1
        val n=try { nativeVerify(bytes) } catch (_: LinkageError) { 99 }
        return if (n in 0..12) n else 99
    }
    fun allowed(requestJson: String): Boolean = check(requestJson)==0
}
