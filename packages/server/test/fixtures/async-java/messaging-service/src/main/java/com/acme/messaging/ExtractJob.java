package com.acme.messaging;

import com.acme.events.Topics;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jms.core.JmsTemplate;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestTemplate;
import software.amazon.awssdk.services.sqs.SqsClient;
import software.amazon.awssdk.services.sqs.model.SendMessageRequest;

@Component
public class ExtractJob {
  private final RestTemplate restTemplate;
  private final KafkaTemplate<String, Account> kafkaTemplate;
  private final SqsClient sqsClient;
  private final JmsTemplate jmsTemplate;
  private StringRedisTemplate redisTemplate;
  @Value("${extract.ysl-url}")
  private String yslUrl;

  public ExtractJob(RestTemplate restTemplate, KafkaTemplate<String, Account> kafkaTemplate, SqsClient sqsClient, JmsTemplate jmsTemplate) {
    this.restTemplate = restTemplate;
    this.kafkaTemplate = kafkaTemplate;
    this.sqsClient = sqsClient;
    this.jmsTemplate = jmsTemplate;
  }

  @Scheduled(cron = "${extract.cron}")
  public void run() {
    Account a = restTemplate.getForObject(yslUrl + "/accounts", Account.class);
    kafkaTemplate.send(Topics.ACCOUNT_EXTRACTS, a);
    audit(a);
  }

  @Scheduled(fixedRate = 60000)
  public void ping() {
    jmsTemplate.convertAndSend("notify.queue", "ping");
    redisTemplate.convertAndSend("cache.accounts", "evict");
  }

  private void audit(Account a) {
    sqsClient.sendMessage(SendMessageRequest.builder().queueUrl("https://sqs.us-east-1.amazonaws.com/123456789012/audit-events").messageBody(a.toString()).build());
  }
}
