package com.acme.orders;

import org.springframework.web.bind.annotation.*;

@RestController
public class OrdersController {
  @GetMapping("/orders/{id}")
  public String one(@PathVariable String id) { return id; }

  @GetMapping("/orders/public/catalog")
  public String catalog() { return ""; }

  @GetMapping("/reports/daily")
  public String daily() { return ""; }

  @GetMapping("/desk/queue")
  public String queue() { return ""; }

  @GetMapping("/partners/feed")
  public String feed() { return ""; }

  @GetMapping("/ping")
  public String ping() { return "pong"; }
}