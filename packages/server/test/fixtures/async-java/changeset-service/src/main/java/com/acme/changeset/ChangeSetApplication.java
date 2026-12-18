package com.acme.changeset;

import java.util.function.Function;
import java.util.function.Supplier;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Bean;

@SpringBootApplication
public class ChangeSetApplication {
  @Bean
  public Function<Extract, AuditEvent> changeSet(ChangeSetWriter writer) {
    return writer::write;
  }

  @Bean
  public Supplier<String> heartbeat() {
    return () -> "alive";
  }
}
