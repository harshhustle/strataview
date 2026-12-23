package com.acme.legacy;

import com.sun.jersey.api.client.Client;
import com.sun.jersey.api.client.WebResource;
import javax.annotation.security.RolesAllowed;
import javax.ws.rs.GET;
import javax.ws.rs.POST;
import javax.ws.rs.Path;
import javax.ws.rs.PathParam;

@Path("/stock")
public class StockResource {
    @GET
    @Path("{sku}")
    public String stock(@PathParam("sku") String sku) {
        WebResource r = Client.create().resource("http://warehouse/stock");
        return r.path(sku).get(String.class);
    }

    @GET
    @Path("status")
    public String status() {
        return "ok";
    }

    @POST
    @RolesAllowed("clerk")
    public void add(String xml) {
    }

    @Path("lookup")
    public Object lookup() {
        return Registry.find("lookup");
    }
}
