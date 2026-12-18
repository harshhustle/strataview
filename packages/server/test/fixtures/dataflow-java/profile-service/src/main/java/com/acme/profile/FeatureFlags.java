package com.acme.profile;

import org.springframework.stereotype.Component;

@Component
public class FeatureFlags {
  public boolean isEnabled(String name) {
    return false;
  }
}
