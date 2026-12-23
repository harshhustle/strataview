package com.acme.quotes;

import javax.xml.ws.Endpoint;
import org.apache.cxf.Bus;
import org.apache.cxf.jaxws.EndpointImpl;
import org.springframework.context.annotation.*;

@Configuration
public class CxfConfig {
  @Bean
  public Endpoint quoteEndpoint(Bus bus, QuoteService service) {
    EndpointImpl endpoint = new EndpointImpl(bus, service);
    endpoint.publish("/quotes");
    return endpoint;
  }
}