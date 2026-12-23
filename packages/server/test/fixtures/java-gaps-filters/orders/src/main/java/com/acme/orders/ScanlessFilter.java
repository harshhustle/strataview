package com.acme.orders;

import jakarta.servlet.*;
import jakarta.servlet.annotation.WebFilter;
import jakarta.servlet.http.*;
import java.io.IOException;

/** The application has no @ServletComponentScan, so Spring Boot never registers this. */
@WebFilter("/*")
public class ScanlessFilter implements Filter {
  @Override
  public void doFilter(ServletRequest req, ServletResponse res, FilterChain chain) throws IOException, ServletException {
    if (((HttpServletRequest) req).getHeader("Authorization") == null) {
      ((HttpServletResponse) res).sendError(401);
      return;
    }
    chain.doFilter(req, res);
  }
}