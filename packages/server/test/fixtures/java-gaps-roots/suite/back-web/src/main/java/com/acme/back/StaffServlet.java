package com.acme.back;

import java.io.IOException;
import javax.servlet.annotation.WebServlet;
import javax.servlet.http.*;

@WebServlet("/staff")
public class StaffServlet extends HttpServlet {
  @Override protected void doGet(HttpServletRequest req, HttpServletResponse res) throws IOException { res.getWriter().print("[]"); }
}