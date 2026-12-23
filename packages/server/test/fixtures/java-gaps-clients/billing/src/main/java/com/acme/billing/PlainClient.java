package com.acme.billing;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.*;
import java.net.*;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

@Component
public class PlainClient {
  @Value("${ledger.url}") private String base;
  private final ObjectMapper mapper = new ObjectMapper();

  public String entry(String id) throws IOException {
    URL url = new URL(base + "/entries/" + id);
    HttpURLConnection c = (HttpURLConnection) url.openConnection();
    c.setRequestProperty("Accept", "application/json");
    return new String(c.getInputStream().readAllBytes());
  }

  public void add(Entry entry) throws IOException {
    HttpURLConnection c = (HttpURLConnection) new URL(base + "/entries").openConnection();
    c.setRequestMethod("POST");
    c.setDoOutput(true);
    c.setRequestProperty("Authorization", "Basic " + System.getenv("LEDGER_BASIC"));
    c.getOutputStream().write(mapper.writeValueAsBytes(entry));
    c.getResponseCode();
  }

  /** One helper, two addresses: two calls. */
  public String both() throws IOException {
    return fetch(base + "/entries") + fetch(base + "/balance");
  }

  private String fetch(String address) throws IOException {
    try (InputStream in = new URL(address).openStream()) { return new String(in.readAllBytes()); }
  }

  /** A file on the class path is no call to another service. */
  public String bundled() throws IOException {
    return new String(PlainClient.class.getResource("/mail.html").openStream().readAllBytes());
  }
}