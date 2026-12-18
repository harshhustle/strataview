package com.example.bind;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api")
public class AccountController {
    @Autowired
    private AccountService accountService;
    @Autowired
    private TokenService tokenService;
    @Autowired
    private DigestHelper digestHelper;

    @PostMapping("/register")
    public void register(@RequestBody String password) {
        accountService.register(password);
    }

    @PostMapping("/login")
    public String login(@RequestBody String name) {
        return tokenService.issue(name);
    }

    @GetMapping("/a")
    public String a() {
        return digestHelper.fingerprint("a");
    }

    @GetMapping("/b")
    public String b() {
        return digestHelper.fingerprint("b");
    }
}
