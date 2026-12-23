package com.acme.portal;

import javax.ws.rs.*;
import org.eclipse.microprofile.rest.client.annotation.ClientHeaderParam;
import org.eclipse.microprofile.rest.client.inject.RegisterRestClient;

@RegisterRestClient(configKey = "balance-api")
@ClientHeaderParam(name = "Authorization", value = "{token}")
@Path("/balance")
public interface BalanceClient {
  @GET
  String balance();
}