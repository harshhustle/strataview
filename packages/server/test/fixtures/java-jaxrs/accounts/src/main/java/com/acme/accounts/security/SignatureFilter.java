package com.acme.accounts.security;

import jakarta.ws.rs.container.ContainerRequestContext;
import jakarta.ws.rs.container.ContainerRequestFilter;
import jakarta.ws.rs.core.Response;

@Signed
public class SignatureFilter implements ContainerRequestFilter {
    private static final String KEY_HEADER = "X-Api-Key";

    @Override
    public void filter(ContainerRequestContext ctx) {
        if (!"k".equals(ctx.getHeaderString(KEY_HEADER))) {
            ctx.abortWith(Response.status(401).build());
        }
    }
}
