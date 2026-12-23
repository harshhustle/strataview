package com.acme.shop.api;

import com.acme.shop.dao.OrderDao;
import javax.inject.Inject;
import javax.ws.rs.GET;
import javax.ws.rs.Path;
import javax.ws.rs.QueryParam;

@Path("catalog")
public class CatalogResource {
    @Inject
    private OrderDao orders;

    @GET
    @Path("open")
    public int open(@QueryParam("region") String region) {
        return orders.countOpen(region);
    }
}
