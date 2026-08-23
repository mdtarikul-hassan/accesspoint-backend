package com.accesspoint.auth.Service;


import com.accesspoint.dto.response.UserResponseDto;

/** Result of a successful register/login/refresh/OAuth2 flow, before it's turned into HTTP. */
public record AuthResult(TokenPair tokens, UserResponseDto user) {
}
