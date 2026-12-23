package com.acme.shop.actions;

import com.opensymphony.xwork2.ActionSupport;
import org.apache.struts2.convention.annotation.*;

@Namespace("/returns")
@ParentPackage("secured")
public class ReturnsAction extends ActionSupport {
  @Action("open")
  public String open() { return SUCCESS; }

  @Action(value = "policy", interceptorRefs = @InterceptorRef("defaultStack"))
  public String policy() { return SUCCESS; }
}