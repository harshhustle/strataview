package com.acme.keys;

import java.util.Map;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/v1")
public class EncryptController {
  @PostMapping("/encrypt")
  public Map<String, String> encrypt(@RequestBody Map<String, String> fields) {
    return fields;
  }
}
