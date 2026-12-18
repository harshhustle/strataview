package com.example.shop;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.NoOpPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.crypto.password.Pbkdf2PasswordEncoder;

@Configuration
public class SecurityConfig {
    @Bean
    public PasswordEncoder legacyEncoder() {
        return NoOpPasswordEncoder.getInstance(); // expect: R17
    }

    @Bean
    public PasswordEncoder weakEncoder() {
        return new BCryptPasswordEncoder(4); // expect: R17
    }

    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder(12);
    }

    @Bean
    public PasswordEncoder pbkdf2Encoder() {
        return new Pbkdf2PasswordEncoder("pepper", 16, 1000, 256); // expect: R17
    }
}
