package com.acme.accounts;

import jakarta.validation.constraints.NotBlank;

public class Account {
    @NotBlank
    private String owner;
    private String iban;
    private Address address;
}
