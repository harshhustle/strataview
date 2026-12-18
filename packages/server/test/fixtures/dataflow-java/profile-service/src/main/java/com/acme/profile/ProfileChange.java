package com.acme.profile;

import org.springframework.data.cassandra.core.mapping.Table;

@Table("profile_changes")
public class ProfileChange {
  public String id;
  public String email;
  public String phone;
}
