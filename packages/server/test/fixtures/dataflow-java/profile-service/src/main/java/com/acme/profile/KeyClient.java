package com.acme.profile;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestTemplate;

@Component
public class KeyClient {
  private final RestTemplate restTemplate;
  @Value("${keys.url}")
  private String keysUrl;

  public KeyClient(RestTemplate restTemplate) {
    this.restTemplate = restTemplate;
  }

  public ProfileChange encrypt(ProfileChange c) {
    return restTemplate.postForObject(keysUrl + "/v1/encrypt", c, ProfileChange.class);
  }
}
