package com.acme.legacy;

import java.io.IOException;
import javax.servlet.*;
import javax.servlet.http.*;

public class LoginFilter implements Filter {
  public void init(FilterConfig c) { }
  public void destroy() { }
  public void doFilter(ServletRequest req, ServletResponse res, FilterChain chain) throws IOException, ServletException {
    HttpSession s = ((HttpServletRequest) req).getSession(false);
    if (s == null || s.getAttribute("user") == null) { ((HttpServletResponse) res).sendRedirect("/login.jsp"); return; }
    chain.doFilter(req, res);
  }
}