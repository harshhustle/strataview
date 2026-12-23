package com.acme.portal;

import javax.ws.rs.*;
import org.eclipse.microprofile.rest.client.inject.RegisterRestClient;

/** Configuration wins over the address in the annotation. */
@RegisterRestClient(baseUri = "http://localhost:9999")
@Path("/entries")
public interface EntriesClient {
  @GET
  @Path("/{id}")
  String entry(@PathParam("id") String id);
}