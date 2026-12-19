package io.github.cassio.ms_auth.application.port.in;

import java.util.UUID;

public interface ManageApplicationUseCase {

    record CreateApplicationCommand(String clientId, UUID workspaceId) {}

    String create(CreateApplicationCommand command);

    String renewSecret(String clientId);

    void revoke(String clientId);
}
