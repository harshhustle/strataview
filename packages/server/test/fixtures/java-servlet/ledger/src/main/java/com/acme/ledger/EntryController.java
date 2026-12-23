package com.acme.ledger;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class EntryController {
    @GetMapping("/entries/{year:[0-9]{4}}")
    public String entries(@PathVariable String year) {
        return year;
    }
}
