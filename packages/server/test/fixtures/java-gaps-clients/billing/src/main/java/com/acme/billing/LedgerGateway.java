package com.acme.billing;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import retrofit2.Retrofit;

@Component
public class LedgerGateway {
  private final LedgerApi api;

  public LedgerGateway(@Value("${ledger.url}") String base) {
    Retrofit retrofit = new Retrofit.Builder().baseUrl("http://ledger:8080/").build();
    this.api = retrofit.create(LedgerApi.class);
  }

  public Entry entry(String id) throws Exception { return api.entry(id).execute().body(); }
  public void add(Entry entry) throws Exception { api.add(entry).execute(); }
}