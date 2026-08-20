package com.accesspoint.repo;


import com.accesspoint.entity.AuthProvider;
import com.accesspoint.entity.Role;
import com.accesspoint.entity.User;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;

public interface UserRepo extends JpaRepository<User,Long> {

    Optional<User> findByEmail(String email);
    Optional<User> findByUserId(String userId);
    boolean existsByEmail(String email);
    boolean existsByRole(Role role);
    boolean existsByPhoneNumber(String phoneNumber);
    Optional<User> findByAuthProviderAndProviderId(AuthProvider authProvider, String providerId);
}
