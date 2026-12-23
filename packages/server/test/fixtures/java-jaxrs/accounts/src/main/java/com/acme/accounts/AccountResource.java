package com.acme.accounts;

import com.acme.accounts.client.LedgerClient;
import jakarta.annotation.security.DenyAll;
import jakarta.annotation.security.PermitAll;
import jakarta.annotation.security.RolesAllowed;
import jakarta.validation.Valid;
import jakarta.ws.rs.*;
import jakarta.ws.rs.core.Context;
import jakarta.ws.rs.core.SecurityContext;
import java.util.List;

@Path("accounts")
@RolesAllowed("teller")
public class AccountResource {
    private final LedgerClient ledger = new LedgerClient();

    @GET
    public List<Account> list(@BeanParam Paging paging) {
        return ledger.accounts();
    }

    @GET
    @Path("{id: [A-Z]{2}\\d{4}}")
    public Account get(@PathParam("id") String id, @HeaderParam("Authorization") String auth, @CookieParam("lang") String lang) {
        return ledger.account(id, auth);
    }

    @POST
    @RolesAllowed({"admin", "manager"})
    public Account create(@Valid Account account) {
        ledger.open(account);
        return account;
    }

    @PUT
    @Path("{id}")
    public Account update(@PathParam("id") String id, Account account) {
        return account;
    }

    @PATCH
    @Path("{id}")
    @DenyAll
    public void patch(@PathParam("id") String id) {
    }

    @GET
    @Path("rates")
    @PermitAll
    public String rates() {
        return "[]";
    }

    /** Sub-resource locator. */
    @Path("{id}/cards")
    public CardResource cards(@PathParam("id") String id) {
        return new CardResource(id);
    }
}
