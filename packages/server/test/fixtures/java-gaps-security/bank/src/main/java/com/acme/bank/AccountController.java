package com.acme.bank;

import org.springframework.web.bind.annotation.*;

@RestController
public class AccountController {
  @GetMapping("/api/accounts/{id}")
  public String one(@PathVariable String id) { return id; }

  @DeleteMapping("/api/accounts/{id}")
  public void close(@PathVariable String id) { }

  @GetMapping("/api/accounts/export")
  public String export() { return "csv"; }

  @GetMapping("/api/status")
  public String status() { return "up"; }

  @GetMapping("/api/closed")
  public String closed() { return ""; }

  @GetMapping("/api/rates")
  public String rates() { return ""; }

  @GetMapping("/public/branches")
  public String branches() { return ""; }

  @GetMapping("/admin/login")
  public String login() { return ""; }

  @GetMapping("/admin/users")
  public String users() { return ""; }

  /** The filter chain is not mapped to this path, so no intercept-url applies. */
  @GetMapping("/internal/dump")
  public String dump() { return ""; }
}