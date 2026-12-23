package com.acme.orders;

import jakarta.servlet.*;
import jakarta.servlet.http.*;
import java.io.IOException;
import org.springframework.stereotype.Component;

@Component
public class LegacyTokenFilter implements Filter {
  @Override
  public void doFilter(ServletRequest req, ServletResponse res, FilterChain chain) throws IOException, ServletException {
    if (((HttpServletRequest) req).getHeader("X-Api-Key") == null) {
      ((HttpServletResponse) res).sendError(401);
      return;
    }
    chain.doFilter(req, res);
  }
}