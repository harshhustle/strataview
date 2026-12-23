package com.acme.ledger;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.web.bind.annotation.*;

@SpringBootApplication
@RestController
public class LedgerApplication {
  public static void main(String[] args) { SpringApplication.run(LedgerApplication.class, args); }

  @GetMapping("/entries") public String list() { return "[]"; }
  @PostMapping("/entries") public void add(@RequestBody String entry) { }
  @GetMapping("/entries/{id}") public String one(@PathVariable String id) { return id; }
  @PutMapping("/entries/{id}") public void replace(@PathVariable String id) { }
  @DeleteMapping("/entries/{id}") public void remove(@PathVariable String id) { }
  @GetMapping("/balance") public String balance() { return "0"; }
  @PutMapping("/archive/{year}") public void archive(@PathVariable int year) { }
}
