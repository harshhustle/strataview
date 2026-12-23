package com.acme.backoffice;

import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.*;

@Controller
@RequestMapping("/invoices")
public class InvoiceController {
    @RequestMapping(value = "/{id}", method = RequestMethod.GET)
    @ResponseBody
    public Invoice get(@PathVariable Long id) {
        return new Invoice();
    }

    @PostMapping
    public String create(@RequestBody Invoice invoice) {
        return "redirect:/invoices";
    }
}
