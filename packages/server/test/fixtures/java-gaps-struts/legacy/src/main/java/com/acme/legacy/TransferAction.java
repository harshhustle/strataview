package com.acme.legacy;

import javax.servlet.http.*;
import org.apache.struts.action.*;

public class TransferAction extends Action {
  public ActionForward execute(ActionMapping mapping, ActionForm form, HttpServletRequest request, HttpServletResponse response) throws Exception {
    return mapping.findForward("done");
  }
}