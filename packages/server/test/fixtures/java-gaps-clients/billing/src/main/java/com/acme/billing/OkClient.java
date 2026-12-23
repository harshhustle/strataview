package com.acme.billing;

import okhttp3.*;
import org.springframework.stereotype.Component;

@Component
public class OkClient {
  private final OkHttpClient http = new OkHttpClient();

  public String list() throws Exception {
    HttpUrl url = HttpUrl.parse("http://ledger:8080").newBuilder().addPathSegment("entries").addQueryParameter("page", "1").build();
    Request request = new Request.Builder().url(url).build();
    try (Response r = http.newCall(request).execute()) { return r.body().string(); }
  }

  public void add() throws Exception {
    Request request = new Request.Builder().url("http://ledger:8080/entries").header("Authorization", Credentials.basic("billing", System.getenv("LEDGER_PW"))).post(RequestBody.create("{}", MediaType.get("application/json"))).build();
    http.newCall(request).execute().close();
  }
}