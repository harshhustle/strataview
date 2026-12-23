package com.acme.billing;

import kong.unirest.Unirest;
import org.springframework.stereotype.Component;

@Component
public class RestLibClient {
  public Entry entry(String id) {
    return Unirest.get("http://ledger:8080/entries/{id}").routeParam("id", id).basicAuth("billing", System.getenv("LEDGER_PW")).asObject(Entry.class).getBody();
  }
}