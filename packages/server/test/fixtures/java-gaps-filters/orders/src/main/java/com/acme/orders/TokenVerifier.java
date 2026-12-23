package com.acme.orders;

import io.jsonwebtoken.Jwts;
import org.springframework.stereotype.Component;

@Component
public class TokenVerifier {
  public boolean verifyJwt(String token) {
    try { Jwts.parser().build().parseSignedClaims(token); return true; } catch (RuntimeException e) { return false; }
  }
}