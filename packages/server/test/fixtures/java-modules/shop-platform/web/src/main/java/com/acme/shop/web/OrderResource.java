package com.acme.shop.web;

import com.acme.shop.dao.OrderDao;
import com.acme.shop.model.Order;
import javax.inject.Inject;
import javax.validation.Valid;
import javax.ws.rs.Consumes;
import javax.ws.rs.GET;
import javax.ws.rs.POST;
import javax.ws.rs.Path;
import javax.ws.rs.PathParam;
import javax.ws.rs.Produces;
import javax.ws.rs.core.MediaType;
import javax.ws.rs.core.Response;

@Path("/orders")
@Produces(MediaType.APPLICATION_JSON)
public class OrderResource {
    @Inject
    private OrderDao orders;

    @GET
    @Path("/{id: \\d+}")
    public Response get(@PathParam("id") Long id) {
        Order order = orders.find(id);
        return Response.ok(order).build();
    }

    @POST
    @Consumes(MediaType.APPLICATION_JSON)
    public Response create(@Valid Order order) {
        orders.save(order);
        return Response.status(201).build();
    }
}
