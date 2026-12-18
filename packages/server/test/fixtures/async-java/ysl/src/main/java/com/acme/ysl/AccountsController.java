package com.acme.ysl;

import com.acme.events.Topics;
import io.awspring.cloud.sqs.annotation.SqsListener;
import org.springframework.jms.annotation.JmsListener;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class AccountsController {
  @GetMapping("/accounts")
  public String accounts() {
    return "{}";
  }

  @SqsListener(Topics.AUDIT_QUEUE)
  public void onAudit(String body) {}

  @JmsListener(destination = "notify.queue")
  public void onNotify(String body) {}
}
