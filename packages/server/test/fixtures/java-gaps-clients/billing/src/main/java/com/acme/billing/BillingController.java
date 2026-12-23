package com.acme.billing;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.web.bind.annotation.*;

@RestController
public class BillingController {
  @Autowired private PlainClient plain;
  @Autowired private JdkClient jdk;
  @Autowired private ApacheClient apache;
  @Autowired private Apache5Client apache5;
  @Autowired private OkClient ok;
  @Autowired private RestLibClient rest;
  @Autowired private LedgerGateway gateway;

  @GetMapping("/plain/{id}")
  public String plain(@PathVariable String id) throws Exception { return plain.entry(id); }

  @PostMapping("/plain")
  public void plainPost(@RequestBody Entry entry) throws Exception { plain.add(entry); }

  @GetMapping("/helper")
  public String helper() throws Exception { return plain.both(); }

  @GetMapping("/jdk/{id}")
  public Entry jdk(@PathVariable String id, @RequestHeader("Authorization") String auth) throws Exception { return jdk.entry(id, auth); }

  @DeleteMapping("/jdk/{id}")
  public void jdkDelete(@PathVariable String id) throws Exception { jdk.remove(id); }

  @GetMapping("/apache/{id}")
  public String apache(@PathVariable String id) throws Exception { return apache.entry(id); }

  @PutMapping("/apache/{id}")
  public void apachePut(@PathVariable String id) throws Exception { apache.replace(id); }

  @PostMapping("/apache5")
  public void apache5() throws Exception { apache5.add(); }

  @GetMapping("/ok")
  public String ok() throws Exception { return ok.list(); }

  @PostMapping("/ok")
  public void okPost() throws Exception { ok.add(); }

  @GetMapping("/unirest/{id}")
  public Entry unirest(@PathVariable String id) { return rest.entry(id); }

  @GetMapping("/retrofit/{id}")
  public Entry retrofit(@PathVariable String id) throws Exception { return gateway.entry(id); }

  @PostMapping("/retrofit")
  public void retrofitPost(@RequestBody Entry entry) throws Exception { gateway.add(entry); }

  @GetMapping("/template")
  public String template() throws Exception { return plain.bundled(); }
}