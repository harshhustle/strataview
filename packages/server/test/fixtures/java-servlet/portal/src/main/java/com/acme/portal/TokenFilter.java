package com.acme.portal;

import com.auth0.jwt.JWT;
import com.auth0.jwt.algorithms.Algorithm;
import java.io.IOException;
import javax.servlet.*;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class TokenFilter implements Filter {
    public void doFilter(ServletRequest req, ServletResponse resp, FilterChain chain) throws IOException, ServletException {
        String header = ((HttpServletRequest) req).getHeader("Authorization");
        if (header == null) {
            ((HttpServletResponse) resp).sendError(HttpServletResponse.SC_UNAUTHORIZED);
            return;
        }
        JWT.require(Algorithm.HMAC256(System.getenv("KEY"))).build().verify(header);
        chain.doFilter(req, resp);
    }
}
