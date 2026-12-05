package com.licensekit.sdk

import android.content.Context
import android.util.AtomicFile
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.io.File
import java.io.FileNotFoundException
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** API 23+. One instance/writer per product namespace. Missing key never decrypts old data. */
class AndroidKeystoreStore(context:Context, private val namespace:String) {
    init { require(namespace.matches(Regex("[A-Za-z0-9_.:-]{1,128}"))) }
    private val file=AtomicFile(File(context.noBackupFilesDir,"licensekit-$namespace.bin"))
    private val alias="licensekit.v2.$namespace"
    private val aad=alias.toByteArray(Charsets.UTF_8)
    private fun key(create:Boolean):SecretKey {
        val ks=KeyStore.getInstance("AndroidKeyStore").apply{load(null)}
        val existing=ks.getKey(alias,null)
        if(existing!=null)return existing as SecretKey
        check(create){"Missing keystore key"}
        val gen=KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES,"AndroidKeyStore")
        gen.init(KeyGenParameterSpec.Builder(alias,KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setRandomizedEncryptionRequired(true).build())
        return gen.generateKey()
    }
    @Synchronized fun load():ByteArray? {
        val data=try{file.openRead().use{it.readNBytesCompat(262145)}}catch(e:FileNotFoundException){if(file.baseFile.exists())throw e;return null}
        require(data.size in 30..262144 && data[0]==1.toByte())
        val cipher=Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE,key(false),GCMParameterSpec(128,data.copyOfRange(1,13)))
        cipher.updateAAD(aad);return cipher.doFinal(data.copyOfRange(13,data.size)).also{require(it.size in 1..131072)}
    }
    @Synchronized fun save(data:ByteArray) {
        require(data.size in 1..131072)
        // If encrypted data exists, a missing key is a storage error, not a fresh activation.
        val cipher=Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE,key(!file.baseFile.exists()))
        cipher.updateAAD(aad);require(cipher.iv.size==12)
        val encrypted=byteArrayOf(1)+cipher.iv+cipher.doFinal(data)
        val out=file.startWrite()
        try{out.write(encrypted);file.finishWrite(out)}catch(t:Throwable){file.failWrite(out);throw t}
    }
    private fun java.io.InputStream.readNBytesCompat(limit:Int):ByteArray {
        val out=java.io.ByteArrayOutputStream();val buf=ByteArray(8192)
        while(out.size()<limit){val n=read(buf,0,minOf(buf.size,limit-out.size()));if(n<0)break;out.write(buf,0,n)}
        return out.toByteArray()
    }
}
