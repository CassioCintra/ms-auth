package io.github.cassio.ms_auth.config;

import io.github.cassio.ms_auth.application.port.out.WorkspaceRoleRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2TokenExchangeAuthenticationToken;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClientException;

import java.util.Optional;
import java.util.Set;
import java.util.UUID;

@Slf4j
@Component
@RequiredArgsConstructor
public class WorkspaceTokenClaims {

    public static final String ROLE_CLAIM = "role";
    private static final String INVALID_TARGET = "invalid_target";

    private final WorkspaceRoleRepository workspaceRoleRepository;
    private final JwtDecoder jwtDecoder;

    public void addTo(JwtClaimsSet.Builder claims, OAuth2TokenExchangeAuthenticationToken exchange) {
        rejectWorkspaceToken(exchange.getSubjectToken());
        UUID workspaceId = requestedWorkspace(exchange.getAudiences());
        String role = findRole(workspaceId, exchange.getSubjectToken())
                .orElseThrow(() -> error(OAuth2ErrorCodes.ACCESS_DENIED, "Not a member of this workspace"));
        claims.claim(TokenCustomizerConfig.WORKSPACE_ID_CLAIM, workspaceId.toString());
        claims.claim(ROLE_CLAIM, role);
    }

    private void rejectWorkspaceToken(String subjectToken) {
        if (jwtDecoder.decode(subjectToken).hasClaim(TokenCustomizerConfig.WORKSPACE_ID_CLAIM)) {
            throw error(OAuth2ErrorCodes.INVALID_REQUEST, "The subject token already belongs to a workspace");
        }
    }

    private static UUID requestedWorkspace(Set<String> audiences) {
        if (audiences.size() != 1) {
            throw error(INVALID_TARGET, "The audience must be exactly one workspace");
        }
        try {
            return UUID.fromString(audiences.iterator().next());
        } catch (IllegalArgumentException ex) {
            throw error(INVALID_TARGET, "The audience must be a workspace id");
        }
    }

    private Optional<String> findRole(UUID workspaceId, String userAccessToken) {
        try {
            return workspaceRoleRepository.findRole(workspaceId, userAccessToken);
        } catch (RestClientException ex) {
            log.error("Workspace role lookup failed [workspaceId={}]", workspaceId, ex);
            throw error(OAuth2ErrorCodes.TEMPORARILY_UNAVAILABLE, "The workspace role could not be checked");
        }
    }

    private static OAuth2AuthenticationException error(String code, String description) {
        return new OAuth2AuthenticationException(new OAuth2Error(code, description, null));
    }
}
