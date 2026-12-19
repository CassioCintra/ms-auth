package io.github.cassio.ms_auth.domain.client;

import java.util.List;
import java.util.UUID;

public record Client(
    String id,
    String clientId,
    String encodedSecret,
    List<String> grantTypes,
    List<String> scopes,
    List<String> redirectUris,
    boolean requireProofKey,
    UUID workspaceId
) {}
