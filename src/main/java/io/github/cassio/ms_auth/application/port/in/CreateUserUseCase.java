package io.github.cassio.ms_auth.application.port.in;

import java.util.UUID;

public interface CreateUserUseCase {

    record CreateUserCommand(
        String username,
        String email,
        String password,
        String fullName
    ) {}

    record UserCreatedView(UUID id, String username, String email) {}

    UserCreatedView create(CreateUserCommand command);
}
