package com.accesspoint.auth.jwt;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

/**
 * Split out from SecurityConfig deliberately: SecurityConfig injects
 * PasswordEncoder via its constructor (for DaoAuthenticationProvider), so
 * PasswordEncoder cannot ALSO be a @Bean method inside SecurityConfig itself
 * — that would be a circular dependency at bean-creation time.
 */

@Configuration
public class ProjectConfig {

    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }

//    @Bean
//    public PasswordEncoder passwordEncoder() {
//        BCryptPasswordEncoder bcrypt = new BCryptPasswordEncoder(12);
//        DelegatingPasswordEncoder encoder = new DelegatingPasswordEncoder(
//                "bcrypt", Map.of("bcrypt", bcrypt));
//        encoder.setDefaultPasswordEncoderForMatches(bcrypt);
//        return encoder;
//    }
}
