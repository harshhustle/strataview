package com.acme.internal;

import javax.ws.rs.GET;
import javax.ws.rs.Path;

@Path("/debug")
public class DebugResource {
    @GET
    public String dump() {
        return "x";
    }
}
