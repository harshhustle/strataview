package com.acme.partner;

import javax.jws.*;

@WebService
public interface OrderService {
  @WebMethod(operationName = "getOrder")
  Order find(@WebParam(name = "orderId") String id);

  void cancel(@WebParam(name = "orderId") String id);
}