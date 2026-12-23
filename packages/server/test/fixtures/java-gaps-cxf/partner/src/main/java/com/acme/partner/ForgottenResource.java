package com.acme.partner;

import javax.ws.rs.*;

/** No <jaxrs:server> lists it, so nothing serves it. */
@Path("/forgotten")
public class ForgottenResource {
  @GET public String get() { return ""; }
}