package com.acme.legacy;

import javax.servlet.http.*;
import org.apache.struts.action.*;
import org.apache.struts.actions.DispatchAction;

public class ManageAction extends DispatchAction {
  public ActionForward open(ActionMapping mapping, ActionForm form, HttpServletRequest request, HttpServletResponse response) { request.getParameter("owner"); return null; }
  public ActionForward close(ActionMapping mapping, ActionForm form, HttpServletRequest request, HttpServletResponse response) { request.getParameter("reason"); return null; }
}