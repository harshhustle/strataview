package com.acme.accounts;

import com.acme.accounts.client.LedgerClient;

public class UserResource extends CrudResource<User> implements CrudApi {
    private final LedgerClient ledger = new LedgerClient();

    @Override
    public User find(long id) {
        return ledger.user(id);
    }

    @Override
    protected void store(User user) {
        ledger.open(null);
    }
}
