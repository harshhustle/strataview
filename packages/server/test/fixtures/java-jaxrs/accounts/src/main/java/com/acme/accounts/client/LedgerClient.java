package com.acme.accounts.client;

import com.acme.accounts.Account;
import com.acme.accounts.User;
import jakarta.ws.rs.client.Client;
import jakarta.ws.rs.client.ClientBuilder;
import jakarta.ws.rs.client.Entity;
import jakarta.ws.rs.client.WebTarget;
import jakarta.ws.rs.core.GenericType;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import java.util.List;

public class LedgerClient {
    private static final String BASE = "http://ledger:8080/ledger";
    private final Client client = ClientBuilder.newClient();
    private final WebTarget accounts;

    public LedgerClient() {
        this.accounts = client.target(BASE).path("accounts");
    }

    public List<Account> accounts() {
        return accounts.request(MediaType.APPLICATION_JSON).get(new GenericType<List<Account>>() {});
    }

    public Account account(String id, String auth) {
        WebTarget target = accounts.path("{id}").resolveTemplate("id", id);
        Response response = target.request().header("Authorization", auth).get();
        return response.readEntity(Account.class);
    }

    public void open(Account account) {
        accounts.request().post(Entity.json(account));
    }

    public User user(long id) {
        return client.target("http://directory/users/" + id).request().buildGet().invoke(User.class);
    }
}
