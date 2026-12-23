package com.acme.shop.dao;

import com.acme.shop.model.Order;
import java.util.List;

public interface OrderDao {
    Order find(Long id);
    List<Order> recent();
    void save(Order order);
    int countOpen(String region);
}
