package com.acme.claims;

import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/claims")
public class ClaimController {
  @GetMapping("/open")
  public String open() { return ""; }

  @GetMapping("/odd")
  public String odd() { return ""; }

  @GetMapping("/{id}")
  public String one(@PathVariable String id) { return id; }

  @PostMapping("/{id}/pay")
  @PreAuthorize("hasRole('CASHIER')")
  public void pay(@PathVariable String id) { }
}

/* a path no intercept-url names */
@RestController
class HealthController {
  @GetMapping("/health")
  public String health() { return "ok"; }
}
