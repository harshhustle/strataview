package com.acme.partner;

import javax.ws.rs.*;

@Path("/status")
public class StatusResource {
  @GET public String status() { return "up"; }
}