package com.example;

import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.Signature;
import java.util.Calendar;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;

/** CBOM fixture: JCA usage with known-weak and known-good choices. */
public class LegacyCrypto {
    private static final String TRANSFORMATION = "AES/GCM/NoPadding";

    byte[] encryptEcb(byte[] data) throws Exception {
        Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding");
        return c.doFinal(data);
    }

    byte[] wrapKey(byte[] data) throws Exception {
        Cipher rsa = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        Cipher gcm = Cipher.getInstance(TRANSFORMATION);
        return rsa.doFinal(data);
    }

    void keys() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(1024);
        kpg.generateKeyPair();
    }

    byte[] digests(byte[] data) throws Exception {
        MessageDigest.getInstance("MD5").digest(data);
        Signature sig = Signature.getInstance("SHA1withRSA");
        Mac mac = Mac.getInstance("HmacSHA256");
        // Cipher.getInstance("DES") is commented out and must not be reported.
        Calendar.getInstance();
        return new SecureRandom().generateSeed(16);
    }

    void tls(SSLSocket socket) throws Exception {
        SSLContext ctx = SSLContext.getInstance("TLSv1");
        socket.setEnabledProtocols(new String[] {"TLSv1.1", "TLSv1.2"});
        SSLContext.getInstance("TLS");
    }
}
