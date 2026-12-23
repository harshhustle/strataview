package com.acme.partner;

import javax.ws.rs.container.*;
import javax.ws.rs.core.Response;
import javax.ws.rs.ext.Provider;

@Provider
public class KeyFilter implements ContainerRequestFilter {
  @Override
  public void filter(ContainerRequestContext ctx) {
    String key = ctx.getHeaderString("X-Api-Key");
    if (key == null || !key.equals(System.getenv("PARTNER_KEY"))) ctx.abortWith(Response.status(401).build());
  }
}