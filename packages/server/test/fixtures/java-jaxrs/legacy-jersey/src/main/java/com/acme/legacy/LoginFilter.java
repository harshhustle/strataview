package com.acme.legacy;

import java.io.IOException;
import javax.servlet.*;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class LoginFilter implements Filter {
    public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain) throws IOException, ServletException {
        HttpServletRequest http = (HttpServletRequest) request;
        // JWT.require(...) is planned
        if (http.getRequestURI().contains("/status")) {
            chain.doFilter(request, response);
            return;
        }
        if (http.getSession().getAttribute("user") == null) {
            ((HttpServletResponse) response).sendRedirect("/login.jsp");
            return;
        }
        chain.doFilter(request, response);
    }
}
