package com.accesspoint.auth.Service;

import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Instant;

@Service
public class OtpService {

    private static final SecureRandom RANDOM = new SecureRandom();

    public String generateOtp(){
        return String.format("%06d", RANDOM.nextInt(1_000_000));
    }

    public boolean isOtpValid(String rawOtp, String storedOtp, Instant expiry){
        if(storedOtp == null || rawOtp == null || expiry == null || expiry.isBefore(Instant.now())){
            return false;
        }
//        return storedOtp.equals(rawOtp);
        // user MessageDigest instead of simple equal()
        return MessageDigest.isEqual(
                storedOtp.getBytes(StandardCharsets.UTF_8),
                rawOtp.getBytes(StandardCharsets.UTF_8)
        );
    }
}
