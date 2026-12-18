package com.acme.changeset;

import org.springframework.data.cassandra.core.mapping.Table;

@Table("change_set")
public class Extract {
  public String offsetId;
  public String payload;
}
