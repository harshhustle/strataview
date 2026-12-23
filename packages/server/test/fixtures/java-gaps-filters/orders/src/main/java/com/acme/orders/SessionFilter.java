package com.acme.orders;

import jakarta.servlet.*;
import jakarta.servlet.http.*;
import java.io.IOException;

public class SessionFilter implements Filter {
  @Override
  public void doFilter(ServletRequest req, ServletResponse res, FilterChain chain) throws IOException, ServletException {
    HttpSession session = ((HttpServletRequest) req).getSession(false);
    if (session == null || session.getAttribute("user") == null) {
      ((HttpServletResponse) res).sendRedirect("/login");
      return;
    }
    chain.doFilter(req, res);
  }
}