package com.example.bind;

import java.security.MessageDigest;
import org.springframework.stereotype.Component;

@Component
public class DigestHelper {
    public String fingerprint(String s) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return new String(md.digest(s.getBytes()));
        } catch (Exception e) {
            return null;
        }
    }
}
