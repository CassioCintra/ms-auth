package io.github.cassio.ms_auth.application.port.out;

import java.util.Optional;
import java.util.UUID;

public interface WorkspaceRoleRepository {

    Optional<String> findRole(UUID workspaceId, String userAccessToken);
}
