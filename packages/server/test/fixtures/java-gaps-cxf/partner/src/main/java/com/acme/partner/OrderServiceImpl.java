package com.acme.partner;

import javax.jws.WebService;

@WebService(endpointInterface = "com.acme.partner.OrderService")
public class OrderServiceImpl implements OrderService {
  @Override public Order find(String id) { return new Order(); }
  @Override public void cancel(String id) { }
  public void helper() { }
}