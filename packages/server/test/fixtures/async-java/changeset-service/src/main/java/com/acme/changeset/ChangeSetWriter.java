package com.acme.changeset;

import org.springframework.data.cassandra.core.CassandraTemplate;
import org.springframework.stereotype.Service;

@Service
public class ChangeSetWriter {
  private final CassandraTemplate cassandraTemplate;

  public ChangeSetWriter(CassandraTemplate cassandraTemplate) {
    this.cassandraTemplate = cassandraTemplate;
  }

  public AuditEvent write(Extract e) {
    cassandraTemplate.insert(e);
    return new AuditEvent();
  }
}
