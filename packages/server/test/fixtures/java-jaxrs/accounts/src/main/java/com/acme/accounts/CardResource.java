package com.acme.accounts;

import jakarta.ws.rs.DELETE;
import jakarta.ws.rs.FormParam;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.PathParam;
import jakarta.ws.rs.core.Context;
import jakarta.ws.rs.core.SecurityContext;

public class CardResource {
    private final String accountId;

    public CardResource(String accountId) {
        this.accountId = accountId;
    }

    @POST
    public void order(@FormParam("kind") String kind) {
    }

    @DELETE
    @Path("{cardId}")
    public void block(@PathParam("cardId") String cardId, @Context SecurityContext security) {
        if (!security.isUserInRole("fraud-desk")) {
            throw new jakarta.ws.rs.ForbiddenException();
        }
    }
}
