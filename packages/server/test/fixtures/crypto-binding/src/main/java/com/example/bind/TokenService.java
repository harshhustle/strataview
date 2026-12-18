package com.example.bind;

import javax.crypto.Mac;
import org.springframework.stereotype.Service;

@Service
public class TokenService {
    public String issue(String name) {
        return sign(name);
    }

    private String sign(String name) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            return new String(mac.doFinal(name.getBytes()));
        } catch (Exception e) {
            return null;
        }
    }
}
