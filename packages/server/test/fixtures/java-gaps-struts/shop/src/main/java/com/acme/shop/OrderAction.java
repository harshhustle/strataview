package com.acme.shop;

import com.opensymphony.xwork2.ActionSupport;

public class OrderAction extends ActionSupport {
  private long id;
  private OrderService service;
  public void setId(long id) { this.id = id; }
  public void setService(OrderService service) { this.service = service; }
  public long getId() { return id; }
  public String list() { return SUCCESS; }
  public String track() { return SUCCESS; }
  public String cancel() { return SUCCESS; }
}

interface OrderService { }