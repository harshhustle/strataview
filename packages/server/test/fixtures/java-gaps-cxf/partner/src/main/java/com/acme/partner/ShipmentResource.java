package com.acme.partner;

import javax.ws.rs.*;

@Path("/shipments")
public class ShipmentResource {
  @GET @Path("/{id}") public String one(@PathParam("id") String id) { return id; }
}