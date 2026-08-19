package com.accesspoint.dto.response;

import com.accesspoint.entity.Role;
import com.fasterxml.jackson.annotation.JsonProperty;
import lombok.Builder;
import lombok.Getter;
import lombok.Setter;


import java.time.Instant;

@Getter
@Setter
@Builder
public class UserResponseDto {
    private String userId;
    private String fullName;
    private String email;
    private String phoneNumber;
    private Role role;
    @JsonProperty("isVerified")
    private boolean isVerified;
    @JsonProperty("isEnabled")
    private boolean isEnabled;
    private Instant createdAt;
    private String profilePictureUrl;
}
