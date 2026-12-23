package com.acme.partner;

import javax.annotation.security.RolesAllowed;
import javax.jws.*;

/** No interceptor enforces the annotation, so it is decoration. */
@WebService
public class RateService {
  @RolesAllowed("trader")
  public double rate(String currency) { return 1.0; }

  @WebMethod(exclude = true)
  public void reload() { }
}