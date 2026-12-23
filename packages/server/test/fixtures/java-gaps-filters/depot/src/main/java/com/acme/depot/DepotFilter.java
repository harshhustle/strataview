package com.acme.depot;

import java.io.IOException;
import javax.servlet.*;
import javax.servlet.annotation.WebFilter;
import javax.servlet.http.*;

@WebFilter("/*")
public class DepotFilter implements Filter {
  public void init(FilterConfig c) { }
  public void destroy() { }
  public void doFilter(ServletRequest req, ServletResponse res, FilterChain chain) throws IOException, ServletException {
    HttpSession s = ((HttpServletRequest) req).getSession(false);
    if (s == null || s.getAttribute("user") == null) { ((HttpServletResponse) res).sendError(401); return; }
    chain.doFilter(req, res);
  }
}
