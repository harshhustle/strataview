package com.acme.desk;

import javax.annotation.security.RolesAllowed;
import javax.ws.rs.*;
import javax.ws.rs.core.MediaType;

@Path("/tickets")
public class TicketResource {
  @POST
  @Consumes(MediaType.APPLICATION_XML)
  public void createFromXml(TicketXml ticket) { }

  @POST
  @Consumes(MediaType.APPLICATION_JSON)
  public void create(Ticket ticket) { }

  @GET
  @Produces("text/csv")
  public String csv() { return ""; }

  @GET
  @Produces({ MediaType.APPLICATION_JSON, "application/vnd.acme.v2+json" })
  public Ticket list() { return null; }
}

class Ticket { public String subject; public int priority; }
class TicketXml { public String title; }