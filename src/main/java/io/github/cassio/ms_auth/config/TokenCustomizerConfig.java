package io.github.cassio.ms_auth.config;

import io.github.cassio.ms_auth.application.port.out.UserRepository;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.oauth2.jwt.JwtClaimNames;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2TokenExchangeAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenCustomizer;

import java.util.List;
import java.util.Objects;
import java.util.UUID;

@Slf4j
@Configuration
@EnableConfigurationProperties(TokenAudienceProperties.class)
public class TokenCustomizerConfig {

    public static final String WORKSPACE_ID_CLAIM = "workspace_id";
    public static final String WORKSPACE_ID_SETTING = "settings.client.workspace-id";

    @Bean
    OAuth2TokenCustomizer<JwtEncodingContext> tokenCustomizer(TokenAudienceProperties audienceProperties,
                                                              UserRepository userRepository,
                                                              WorkspaceTokenClaims workspaceTokenClaims) {
        return context -> {
            if (!OAuth2TokenType.ACCESS_TOKEN.equals(context.getTokenType())) {
                return;
            }
            // aud = recursos dos escopos concedidos (ex.: flags:read -> consul), no lugar do client_id
            List<String> audiences = context.getAuthorizedScopes().stream()
                .map(audienceProperties.audiences()::get)
                .filter(Objects::nonNull)
                .distinct()
                .sorted()
                .toList();
            if (!audiences.isEmpty()) {
                context.getClaims().audience(audiences);
            }
            if (AuthorizationGrantType.CLIENT_CREDENTIALS.equals(context.getAuthorizationGrantType())
                    && context.getRegisteredClient().getClientSettings().getSetting(WORKSPACE_ID_SETTING) instanceof String workspaceId) {
                context.getClaims().claim(WORKSPACE_ID_CLAIM, workspaceId);
            }
            if (context.getAuthorizationGrant() instanceof OAuth2TokenExchangeAuthenticationToken exchange) {
                workspaceTokenClaims.addTo(context.getClaims(), exchange);
            }
            if (context.getPrincipal() instanceof UsernamePasswordAuthenticationToken) {
                userRepository.findById(UUID.fromString(context.getPrincipal().getName())).ifPresent(user -> context.getClaims()
                    .claim("email", user.email())
                    .claim("name", user.fullName()));
            }
            logIssuedToken(context);
        };
    }

    private static void logIssuedToken(JwtEncodingContext context) {
        context.getClaims().claims(claims -> log.info(
            "Access token issued [clientId={}, grantType={}, subject={}, workspaceId={}, scopes={}]",
            context.getRegisteredClient().getClientId(), context.getAuthorizationGrantType().getValue(),
            claims.get(JwtClaimNames.SUB), claims.get(WORKSPACE_ID_CLAIM), context.getAuthorizedScopes()));
    }
}
