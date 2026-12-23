package com.acme.legacy;

import org.apache.struts.action.ActionForm;

public class SearchForm extends ActionForm {
  private String query;
  public String getQuery() { return query; }
  public void setQuery(String query) { this.query = query; }
}