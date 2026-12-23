package com.acme.portal;

import javax.inject.Inject;
import javax.ws.rs.*;
import javax.ws.rs.client.ClientBuilder;
import org.eclipse.microprofile.rest.client.inject.RestClient;
import org.jboss.resteasy.client.jaxrs.ResteasyWebTarget;

@Path("/portal")
public class PortalResource {
  @Inject @RestClient EntriesClient entries;
  @Inject @RestClient BalanceClient balances;

  @GET
  @Path("/entries/{id}")
  public String entry(@PathParam("id") String id) { return entries.entry(id); }

  @GET
  @Path("/balance")
  public String balance() { return balances.balance(); }

  @PUT
  @Path("/archive/{year}")
  public void archive(@PathParam("year") int year) {
    ResteasyWebTarget target = (ResteasyWebTarget) ClientBuilder.newClient().target("http://ledger:8080");
    ArchiveApi api = target.proxy(ArchiveApi.class);
    api.archive(year);
  }
}