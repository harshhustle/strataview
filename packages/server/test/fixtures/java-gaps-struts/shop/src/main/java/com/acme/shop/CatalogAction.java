package com.acme.shop;

import com.opensymphony.xwork2.ActionSupport;

public class CatalogAction extends ActionSupport {
  private String category;
  public void setCategory(String category) { this.category = category; }
  @Override public String execute() { return SUCCESS; }
}