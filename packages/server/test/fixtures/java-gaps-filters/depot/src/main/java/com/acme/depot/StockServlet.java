package com.acme.depot;

import java.io.IOException;
import javax.servlet.annotation.WebServlet;
import javax.servlet.http.*;

/** web.xml is metadata-complete, so the container ignores this annotation and the filter's. */
@WebServlet("/annotated-stock")
public class StockServlet extends HttpServlet {
  @Override
  protected void doGet(HttpServletRequest req, HttpServletResponse res) throws IOException { res.getWriter().print(req.getParameter("sku")); }
}