package com.acme.shop.dao;

import com.acme.shop.model.Order;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.util.List;
import javax.persistence.EntityManager;
import javax.persistence.PersistenceContext;

public class JpaOrderDao implements OrderDao {
    private static final String COUNT = "SELECT count(*) FROM open_orders WHERE region = ?";

    @PersistenceContext
    private EntityManager em;
    private javax.sql.DataSource dataSource;

    public Order find(Long id) {
        return em.find(Order.class, id);
    }

    public List<Order> recent() {
        return em.createQuery("select o from Order o order by o.id desc", Order.class).getResultList();
    }

    public void save(Order order) {
        em.persist(order);
    }

    public int countOpen(String region) {
        try (Connection connection = dataSource.getConnection()) {
            PreparedStatement ps = connection.prepareStatement(COUNT);
            ps.setString(1, region);
            return ps.executeQuery().getInt(1);
        } catch (java.sql.SQLException e) {
            throw new IllegalStateException(e);
        }
    }
}
