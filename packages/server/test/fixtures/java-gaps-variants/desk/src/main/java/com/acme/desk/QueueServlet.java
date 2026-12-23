package com.acme.desk;

import java.io.IOException;
import javax.servlet.annotation.*;
import javax.servlet.http.*;

@WebServlet("/queue")
@ServletSecurity(
  value = @HttpConstraint(rolesAllowed = "agent"),
  httpMethodConstraints = {
    @HttpMethodConstraint("GET"),
    @HttpMethodConstraint(value = "DELETE", emptyRoleSemantic = ServletSecurity.EmptyRoleSemantic.DENY)
  })
public class QueueServlet extends HttpServlet {
  @Override protected void doGet(HttpServletRequest req, HttpServletResponse res) throws IOException { res.getWriter().print("[]"); }
  @Override protected void doPost(HttpServletRequest req, HttpServletResponse res) throws IOException { req.getParameter("ticket"); }
  @Override protected void doDelete(HttpServletRequest req, HttpServletResponse res) throws IOException { res.setStatus(204); }
}
