package com.accesspoint.service.impl;


import com.accesspoint.dto.response.UserResponseDto;
import com.accesspoint.mapper.UserMapper;
import com.accesspoint.repo.UserRepo;
import com.accesspoint.service.UserService;
import lombok.RequiredArgsConstructor;

import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;

@Service
@RequiredArgsConstructor
public class UserServiceImpl implements UserService {

    private final UserRepo userRepo;
    private final UserMapper userMapper;

    @Override
    public UserResponseDto getCurrentUserProfile(String email) {
        var user = userRepo.findByEmail(email)
                .orElseThrow(() -> new UsernameNotFoundException(email));
        return userMapper.toResponseDto(user);
    }
}
