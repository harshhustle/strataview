package com.acme.accounts;

import jakarta.ws.rs.POST;

public abstract class CrudResource<T> {
    @POST
    public T add(T entity) {
        store(entity);
        return entity;
    }

    protected abstract void store(T entity);
}
