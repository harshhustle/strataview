package com.acme.billing;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.net.URI;
import java.net.http.*;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

@Component
public class JdkClient {
  private static final String ENTRIES = "/entries/";
  @Value("${ledger.url}") private String base;
  private final HttpClient client = HttpClient.newHttpClient();

  public Entry entry(String id, String auth) throws Exception {
    HttpRequest request = HttpRequest.newBuilder().uri(URI.create(base + ENTRIES + id)).header("Authorization", auth).GET().build();
    HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());
    return new ObjectMapper().readValue(response.body(), Entry.class);
  }

  public void remove(String id) throws Exception {
    HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(base + ENTRIES + id));
    b.DELETE();
    client.sendAsync(b.build(), HttpResponse.BodyHandlers.discarding());
  }
}