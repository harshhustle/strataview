package com.acme.billing;

import org.apache.http.HttpHost;
import org.apache.http.client.methods.*;
import org.apache.http.client.utils.URIBuilder;
import org.apache.http.entity.StringEntity;
import org.apache.http.impl.client.*;
import org.apache.http.util.EntityUtils;
import org.springframework.stereotype.Component;

@Component
public class ApacheClient {
  private final CloseableHttpClient http = HttpClients.createDefault();

  public String entry(String id) throws Exception {
    URIBuilder uri = new URIBuilder("http://ledger:8080");
    uri.setPath("/entries/" + id);
    uri.addParameter("full", "true");
    HttpGet get = new HttpGet(uri.build());
    try (CloseableHttpResponse r = http.execute(get)) { return EntityUtils.toString(r.getEntity()); }
  }

  public void replace(String id) throws Exception {
    HttpUriRequest put = RequestBuilder.put("http://ledger:8080/entries/" + id).addHeader("Authorization", "Bearer " + System.getenv("LEDGER_TOKEN")).setEntity(new StringEntity("{}")).build();
    http.execute(put).close();
  }
}