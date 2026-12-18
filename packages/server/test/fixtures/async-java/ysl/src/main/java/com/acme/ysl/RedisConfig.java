package com.acme.ysl;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.data.redis.connection.RedisConnectionFactory;
import org.springframework.data.redis.listener.PatternTopic;
import org.springframework.data.redis.listener.RedisMessageListenerContainer;
import org.springframework.data.redis.listener.adapter.MessageListenerAdapter;

@Configuration
public class RedisConfig {
  @Bean
  public RedisMessageListenerContainer container(RedisConnectionFactory cf, CacheEvictor evictor) {
    RedisMessageListenerContainer container = new RedisMessageListenerContainer();
    container.setConnectionFactory(cf);
    container.addMessageListener(new MessageListenerAdapter(evictor, "evict"), new PatternTopic("cache.*"));
    return container;
  }
}
