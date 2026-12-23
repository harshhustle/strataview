package com.acme.portal;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;

public class AuditDao {
    void record(String who) {
        try (Connection c = DriverManager.getConnection("jdbc:h2:mem:audit")) {
            String sql = "INSERT INTO audit_log (who) VALUES (?)";
            c.prepareStatement(sql).executeUpdate();
        } catch (SQLException e) {
            throw new IllegalStateException(e);
        }
    }
}
