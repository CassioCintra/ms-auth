package io.github.cassio.ms_auth.adapter.in.web.user.response;

import java.util.UUID;

public record UserCreatedResponse(UUID id, String username, String email) {}
