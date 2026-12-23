package com.acme.billing;

import retrofit2.Call;
import retrofit2.http.*;

public interface LedgerApi {
  @GET("entries/{id}")
  Call<Entry> entry(@Path("id") String id);

  @POST("entries")
  Call<Void> add(@Body Entry entry);
}