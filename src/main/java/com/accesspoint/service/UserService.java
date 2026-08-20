package com.accesspoint.service;


import com.accesspoint.dto.response.UserResponseDto;

public interface UserService {

    UserResponseDto getCurrentUserProfile(String email);
}
