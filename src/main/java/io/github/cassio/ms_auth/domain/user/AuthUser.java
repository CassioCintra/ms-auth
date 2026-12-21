package io.github.cassio.ms_auth.domain.user;

import java.util.List;
import java.util.UUID;

public record AuthUser(
    UUID id,
    String username,
    String password,
    String email,
    String fullName,
    boolean enabled,
    List<String> authorities
) {}
