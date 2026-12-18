package com.example.bind;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

@Service
public class AccountService {
    @Autowired
    private PasswordEncoder passwordEncoder;

    public String register(String password) {
        return passwordEncoder.encode(password);
    }
}
