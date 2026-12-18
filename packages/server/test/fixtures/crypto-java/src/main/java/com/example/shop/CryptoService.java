package com.example.shop;

import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.cert.X509Certificate;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

@Service
public class CryptoService {
    private static final String CARD_CIPHER = "DESede/CBC/PKCS5Padding";

    @Value("${crypto.cipher}")
    private String configuredCipher;

    public byte[] encryptCard(byte[] pan, byte[] key) throws Exception {
        Cipher c = Cipher.getInstance(CARD_CIPHER); // expect: R15
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "DESede"));
        return c.doFinal(pan);
    }

    public byte[] encryptDefault(byte[] data, byte[] key) throws Exception {
        Cipher c = Cipher.getInstance("AES"); // expect: R15
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"));
        return c.doFinal(data);
    }

    public byte[] encryptFixedIv(byte[] data) throws Exception {
        Cipher c = Cipher.getInstance("AES/CBC/PKCS5Padding"); // expect: R15
        SecretKeySpec k = new SecretKeySpec("0123456789abcdef".getBytes(), "AES"); // expect: R21
        c.init(Cipher.ENCRYPT_MODE, k, new IvParameterSpec(new byte[16]));
        return c.doFinal(data);
    }

    public byte[] encrypt(byte[] data, javax.crypto.SecretKey key, byte[] iv) throws Exception {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, iv));
        return c.doFinal(data);
    }

    public byte[] wrapKey(byte[] data, java.security.PublicKey pub) throws Exception {
        Cipher c = Cipher.getInstance("RSA/ECB/PKCS1Padding"); // expect: R15
        c.init(Cipher.ENCRYPT_MODE, pub);
        return c.doFinal(data);
    }

    public java.security.KeyPair signingKeys() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA"); // expect: R16
        kpg.initialize(1024);
        return kpg.generateKeyPair();
    }

    public String storePassword(String password) throws Exception {
        MessageDigest md = MessageDigest.getInstance("MD5"); // expect: R15
        return new String(md.digest(password.getBytes()));
    }

    public String etag(byte[] body) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-1");
        return new java.math.BigInteger(1, md.digest(body)).toString(16);
    }

    public String fingerprint(byte[] body) throws Exception {
        return new String(MessageDigest.getInstance("SHA-256").digest(body));
    }

    public SSLContext partnerTls() throws Exception {
        SSLContext ctx = SSLContext.getInstance("TLSv1"); // expect: R19
        TrustManager[] trustAll = { new X509TrustManager() { // expect: R19
            public void checkClientTrusted(X509Certificate[] chain, String authType) {}
            public void checkServerTrusted(X509Certificate[] chain, String authType) {}
            public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
        } };
        ctx.init(null, trustAll, new java.security.SecureRandom());
        return ctx;
    }
}
