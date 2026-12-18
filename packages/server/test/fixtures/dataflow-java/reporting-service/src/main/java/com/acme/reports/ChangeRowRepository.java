package com.acme.reports;

import org.springframework.data.cassandra.repository.CassandraRepository;

public interface ChangeRowRepository extends CassandraRepository<ChangeRow, String> {}
