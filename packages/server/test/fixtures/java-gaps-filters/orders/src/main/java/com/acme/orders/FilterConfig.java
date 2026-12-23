package com.acme.orders;

import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
public class FilterConfig {
  @Bean
  public FilterRegistrationBean<TokenFilter> tokenFilter(TokenVerifier verifier) {
    FilterRegistrationBean<TokenFilter> reg = new FilterRegistrationBean<>();
    reg.setFilter(new TokenFilter(verifier));
    reg.addUrlPatterns("/orders/*", "/reports/*");
    reg.setOrder(10);
    return reg;
  }

  @Bean
  public FilterRegistrationBean<SessionFilter> sessionFilter() {
    FilterRegistrationBean<SessionFilter> reg = new FilterRegistrationBean<>(new SessionFilter());
    reg.setUrlPatterns(java.util.List.of("/desk/*"));
    return reg;
  }

  /** Switched off: a registration that exists only to stop the container from using the bean. */
  @Bean
  public FilterRegistrationBean<LegacyTokenFilter> legacyFilter(LegacyTokenFilter filter) {
    FilterRegistrationBean<LegacyTokenFilter> reg = new FilterRegistrationBean<>(filter);
    reg.setEnabled(false);
    return reg;
  }

  @Bean
  @ConditionalOnProperty("partners.auth.enabled")
  public FilterRegistrationBean<PartnerFilter> partnerFilter() {
    FilterRegistrationBean<PartnerFilter> reg = new FilterRegistrationBean<>(new PartnerFilter());
    reg.addUrlPatterns("/partners/*");
    return reg;
  }
}