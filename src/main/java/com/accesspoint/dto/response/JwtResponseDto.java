package com.accesspoint.dto.response;

import lombok.Builder;
import lombok.Getter;
import lombok.Setter;

@Getter
@Setter
@Builder
public class JwtResponseDto {
    private String accessToken;
    private String refreshToken;
//    private long expiresIn;
    private UserResponseDto user;
}
