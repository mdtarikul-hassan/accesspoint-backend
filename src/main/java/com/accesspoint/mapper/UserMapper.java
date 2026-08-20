package com.accesspoint.mapper;


import com.accesspoint.dto.response.UserResponseDto;
import com.accesspoint.entity.User;
import org.springframework.stereotype.Component;

@Component
public class UserMapper {

    public UserResponseDto toResponseDto(User user) {
        return UserResponseDto.builder()
                .userId(user.getUserId())
                .fullName(user.getFullName())
                .email(user.getEmail())
                .phoneNumber(user.getPhoneNumber())
                .profilePictureUrl(user.getProfilePictureUrl())
                .role(user.getRole())
                .isVerified(user.getIsVerified())
                .isEnabled(user.isEnable())
                .createdAt(user.getCreatedAt())
                .build();
    }
}
