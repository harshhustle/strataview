package com.acme.tariffs;

import javax.annotation.security.RolesAllowed;
import javax.ejb.Stateless;
import javax.jws.WebService;

/** A Java EE server publishes this itself; EJB roles are enforced. */
@Stateless
@WebService(serviceName = "Tariffs")
public class TariffService {
  @RolesAllowed("customs")
  public String tariff(String code) { return code; }
}
