package com.acme.billing;

import org.apache.hc.client5.http.impl.classic.*;
import org.apache.hc.core5.http.*;
import org.apache.hc.core5.http.io.support.ClassicRequestBuilder;
import org.springframework.stereotype.Component;

@Component
public class Apache5Client {
  private final CloseableHttpClient http = HttpClients.createDefault();
  private final HttpHost ledger = new HttpHost("http", "ledger", 8080);

  public void add() throws Exception {
    ClassicHttpRequest post = ClassicRequestBuilder.post("/entries").build();
    http.execute(ledger, post, r -> null);
  }
}