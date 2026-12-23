package com.acme.portal;

import javax.ws.rs.*;

@Path("/archive")
public interface ArchiveApi {
  @PUT
  @Path("/{year}")
  void archive(@PathParam("year") int year);
}