package com.example.shop;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import java.security.SecureRandom;
import java.util.Random;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api")
public class TokenController {
    private static final String SECRET = "change-me-please-0123456789";
    private final SecureRandom secureRandom = new SecureRandom();

    @PostMapping("/token")
    public String issue(@RequestParam String user) {
        return Jwts.builder().setSubject(user).signWith(SignatureAlgorithm.HS256, SECRET).compact(); // expect: R21
    }

    @GetMapping("/whoami")
    public String whoami(@RequestHeader("Authorization") String header) {
        Claims claims = Jwts.parser().parseClaimsJwt(header.substring(7)).getBody(); // expect: R18
        return claims.getSubject();
    }

    @PostMapping("/otp")
    public String otp() {
        int otpCode = new Random().nextInt(1000000); // expect: R20
        return String.format("%06d", otpCode);
    }

    @PostMapping("/otp-v2")
    public String otpV2() {
        int otpCode = secureRandom.nextInt(1000000);
        return String.format("%06d", otpCode);
    }

    @GetMapping("/shuffle")
    public int shuffle() {
        int slot = new Random().nextInt(10);
        return slot;
    }
}
