package com.example

import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec
import javax.crypto.Cipher
import javax.crypto.KEM
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.engines.AESEngine
import org.bouncycastle.crypto.engines.DESedeEngine
import org.bouncycastle.crypto.macs.HMac
import org.bouncycastle.crypto.modes.GCMBlockCipher

/* CBOM fixture: Kotlin JCA, BouncyCastle and post-quantum usage. */
class Modern(private val mode: String) {
    fun ec() = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }

    fun rsa() = KeyPairGenerator.getInstance("RSA").apply { initialize(3072) }

    fun dynamic() = Cipher.getInstance("AES/$mode/PKCS5Padding")

    fun pq() = KEM.getInstance("ML-KEM-768")

    fun bc() {
        val aead = GCMBlockCipher.newInstance(AESEngine.newInstance())
        val mac = HMac(SHA256Digest())
        val legacy = DESedeEngine()
    }

    fun props() {
        System.setProperty("jdk.tls.client.protocols", "TLSv1.3,SSLv3")
    }
}
