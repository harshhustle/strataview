package com.acme.accounts;

import com.acme.accounts.security.JwtFilter;
import com.acme.accounts.security.SignatureFilter;
import jakarta.ws.rs.ApplicationPath;
import org.glassfish.jersey.server.ResourceConfig;
import org.glassfish.jersey.server.filter.RolesAllowedDynamicFeature;

@ApplicationPath("/api/*")
public class AccountsApp extends ResourceConfig {
    public AccountsApp() {
        register(AccountResource.class);
        register(UserResource.class);
        register(new PartnerResource());
        register(JwtFilter.class);
        register(SignatureFilter.class);
        register(RolesAllowedDynamicFeature.class);
    }
}
