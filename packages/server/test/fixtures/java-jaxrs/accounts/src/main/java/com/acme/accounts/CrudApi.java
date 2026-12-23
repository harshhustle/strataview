package com.acme.accounts;

import jakarta.ws.rs.GET;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.PathParam;

@Path("/users")
public interface CrudApi {
    @GET
    @Path("/{userId}")
    User find(@PathParam("userId") long userId);
}
