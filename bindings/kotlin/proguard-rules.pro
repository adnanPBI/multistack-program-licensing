# JNI symbol names depend on this exact class and native method names.
-keep class com.licensekit.sdk.LicenseKit { *; }
-keep class com.licensekit.sdk.ManagedLicense { *; }
-keep interface com.licensekit.sdk.HostEffect { *; }
-keepclassmembers class * implements com.licensekit.sdk.HostEffect { byte[] exchange(byte[]); }
