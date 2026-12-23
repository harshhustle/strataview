package com.acme.shop.model;

import javax.persistence.Column;
import javax.persistence.Entity;
import javax.persistence.Id;
import javax.persistence.Table;
import javax.validation.constraints.NotNull;

@Entity
@Table(name = "orders")
public class Order {
    @Id
    private Long id;
    @NotNull
    @Column(name = "customer_email")
    private String customerEmail;
    private int quantity;
}
