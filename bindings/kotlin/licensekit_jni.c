#include <jni.h>
#include "licensekit.h"
JNIEXPORT jint JNICALL Java_com_licensekit_sdk_LicenseKit_nativeAbiVersion(JNIEnv *env, jclass cls) {
    (void)env; (void)cls; return (jint)lk_abi_version();
}
JNIEXPORT jint JNICALL Java_com_licensekit_sdk_LicenseKit_nativeVerify(JNIEnv *env, jclass cls, jbyteArray request) {
    (void)cls;
    if (!request) return LK_INVALID_INPUT;
    jsize size=(*env)->GetArrayLength(env, request);
    if (size<=0 || size>131072) return LK_INVALID_INPUT;
    jbyte *bytes=(*env)->GetByteArrayElements(env, request, NULL);
    if (!bytes) return LK_INTERNAL; /* JVM may also have a pending allocation exception. */
    int32_t status=lk_verify_json((const uint8_t *)bytes, (size_t)size);
    (*env)->ReleaseByteArrayElements(env, request, bytes, JNI_ABORT);
    return (jint)status;
}
typedef struct { JNIEnv *env; jobject host; jmethodID method; } lk_ctx;
static size_t host_exchange(void *raw,const uint8_t *req,size_t n,uint8_t *out,size_t cap){
    lk_ctx *c=(lk_ctx*)raw;JNIEnv *e=c->env;if(n>262144)return 0;
    jbyteArray input=(*e)->NewByteArray(e,(jsize)n);if(!input)return 0;
    (*e)->SetByteArrayRegion(e,input,0,(jsize)n,(const jbyte*)req);
    if((*e)->ExceptionCheck(e)){(*e)->ExceptionClear(e);(*e)->DeleteLocalRef(e,input);return 0;}
    jbyteArray response=(jbyteArray)(*e)->CallObjectMethod(e,c->host,c->method,input);(*e)->DeleteLocalRef(e,input);
    if((*e)->ExceptionCheck(e)){(*e)->ExceptionClear(e);return 0;}if(!response)return 0;
    jsize len=(*e)->GetArrayLength(e,response);if(len<=0||(size_t)len>cap){(*e)->DeleteLocalRef(e,response);return 0;}
    (*e)->GetByteArrayRegion(e,response,0,len,(jbyte*)out);(*e)->DeleteLocalRef(e,response);
    if((*e)->ExceptionCheck(e)){(*e)->ExceptionClear(e);return 0;}return (size_t)len;
}
JNIEXPORT jint JNICALL Java_com_licensekit_sdk_ManagedLicense_nativeManagedVersion(JNIEnv *e,jobject self){(void)e;(void)self;return (jint)lk_managed_version();}
JNIEXPORT jint JNICALL Java_com_licensekit_sdk_ManagedLicense_nativeExecute(JNIEnv *e,jobject self,jbyteArray request,jobject effect){
    (void)self;if(!request||!effect)return LK_INVALID_INPUT;
    jsize n=(*e)->GetArrayLength(e,request);if(n<=0||n>131072)return LK_INVALID_INPUT;
    jclass cls=(*e)->GetObjectClass(e,effect);if(!cls)return LK_INTERNAL;
    jmethodID method=(*e)->GetMethodID(e,cls,"exchange","([B)[B");(*e)->DeleteLocalRef(e,cls);if(!method)return LK_INTERNAL;
    jbyte *bytes=(*e)->GetByteArrayElements(e,request,NULL);if(!bytes)return LK_INTERNAL;
    lk_ctx c={e,effect,method};int result=lk_managed_execute((const uint8_t*)bytes,(size_t)n,host_exchange,&c);
    (*e)->ReleaseByteArrayElements(e,request,bytes,JNI_ABORT);return result;
}
