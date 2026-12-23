package com.acme.legacy;

import javax.servlet.http.*;
import org.apache.struts.action.*;

public class SearchAction extends Action {
  public ActionForward execute(ActionMapping mapping, ActionForm form, HttpServletRequest request, HttpServletResponse response) throws Exception {
    request.setAttribute("sort", request.getParameter("sort"));
    return mapping.findForward("success");
  }
}