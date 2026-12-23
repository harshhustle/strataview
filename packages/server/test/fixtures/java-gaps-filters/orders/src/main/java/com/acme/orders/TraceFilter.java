package com.acme.orders;

import jakarta.servlet.*;
import java.io.IOException;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;

/** Runs in front of everything and checks nobody. */
@Component
@Order(1)
public class TraceFilter implements Filter {
  @Override
  public void doFilter(ServletRequest req, ServletResponse res, FilterChain chain) throws IOException, ServletException {
    req.setAttribute("trace", java.util.UUID.randomUUID().toString());
    chain.doFilter(req, res);
  }
}