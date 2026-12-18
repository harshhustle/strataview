package com.acme.reports;

import org.springframework.data.cassandra.core.mapping.Table;

@Table("profile_changes")
public class ChangeRow {
  public String id;
  public String email;
  public String phone;
}
