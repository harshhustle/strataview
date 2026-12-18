package com.acme.profile;

import org.springframework.data.cassandra.repository.CassandraRepository;

public interface ProfileChangeRepository extends CassandraRepository<ProfileChange, String> {}
