package com.acme.shop;

import com.opensymphony.xwork2.ActionSupport;

public class SigninAction extends ActionSupport {
  private String login;
  private String secret;
  public void setLogin(String login) { this.login = login; }
  public void setSecret(String secret) { this.secret = secret; }
  public String signin() { return SUCCESS; }
}