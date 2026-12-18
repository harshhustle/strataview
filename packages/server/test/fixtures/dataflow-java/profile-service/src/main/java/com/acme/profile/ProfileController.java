package com.acme.profile;

import org.springframework.web.bind.annotation.*;
import org.springframework.web.client.RestTemplate;

@RestController
public class ProfileController {
  private final ProfileChangeRepository repo;
  private final KeyClient keyClient;
  private final FeatureFlags flags;
  private final RestTemplate restTemplate;

  public ProfileController(ProfileChangeRepository repo, KeyClient keyClient, FeatureFlags flags, RestTemplate restTemplate) {
    this.repo = repo;
    this.keyClient = keyClient;
    this.flags = flags;
    this.restTemplate = restTemplate;
  }

  @PostMapping("/profiles")
  public void save(@RequestHeader(value = "X-Protect-PII", required = false) String protectHeader, @RequestBody ProfileChange change) {
    ProfileChange stored = change;
    if (protectHeader != null) {
      stored = keyClient.encrypt(change);
    }
    repo.save(stored);
    if (flags.isEnabled("notify-on-change")) {
      restTemplate.postForObject("http://notification-service/v1/sms", change, Void.class);
    }
  }
}
