package com.acme.ysl;

import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Component;

@Component
public class CacheEvictor {
  private final StringRedisTemplate redisTemplate;

  public CacheEvictor(StringRedisTemplate redisTemplate) {
    this.redisTemplate = redisTemplate;
  }

  public void evict(String key) {
    redisTemplate.delete(key);
  }
}
