package com.acme.quotes;

import javax.jws.WebService;
import org.springframework.stereotype.Component;

@Component
@WebService
public class QuoteService {
  public String quote(String product) { return product; }
}