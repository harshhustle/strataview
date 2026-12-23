package com.acme.shop.actions;

import com.opensymphony.xwork2.ActionSupport;

/** Named by convention: StoreFinderAction answers store-finder.action. */
public class StoreFinderAction extends ActionSupport {
  @Override public String execute() { return SUCCESS; }
}
