package com.acme.accounts;

import com.acme.accounts.security.Signed;
import jakarta.annotation.security.PermitAll;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;

@Path("partner")
public class PartnerResource {
    @POST
    @Path("events")
    @Signed
    @PermitAll
    public void events(java.util.Map<String, String> event) {
    }
}
