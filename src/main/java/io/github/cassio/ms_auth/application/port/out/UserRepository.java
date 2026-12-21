package io.github.cassio.ms_auth.application.port.out;

import io.github.cassio.ms_auth.domain.user.AuthUser;

import java.util.Optional;
import java.util.UUID;

public interface UserRepository {

    Optional<AuthUser> findById(UUID id);

    Optional<AuthUser> findByUsername(String username);

    Optional<AuthUser> findByEmail(String email);

    boolean existsByUsername(String username);

    AuthUser save(AuthUser user);

    void update(AuthUser user);
}
