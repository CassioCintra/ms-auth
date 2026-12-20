package io.github.cassio.ms_auth.config;

import lombok.RequiredArgsConstructor;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.authentication.AuthenticationServiceException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.oauth2.core.ClaimAccessor;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.OAuth2RefreshToken;
import org.springframework.security.oauth2.core.OAuth2Token;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AccessTokenAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.context.AuthorizationServerContextHolder;
import org.springframework.security.oauth2.server.authorization.token.DefaultOAuth2TokenContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenGenerator;

import java.security.Principal;

@RequiredArgsConstructor
public class PasswordGrantProvider implements AuthenticationProvider {

    private final AuthenticationManager userAuthentication;
    private final OAuth2AuthorizationService authorizationService;
    private final OAuth2TokenGenerator<?> tokenGenerator;

    @Override
    public Authentication authenticate(Authentication authentication) {
        var grant = (PasswordGrantToken) authentication;
        var clientAuthentication = authenticatedClient(grant);
        var client = clientAuthentication.getRegisteredClient();
        if (!client.getAuthorizationGrantTypes().contains(PasswordGrantToken.PASSWORD_GRANT)) {
            throw error(OAuth2ErrorCodes.UNAUTHORIZED_CLIENT);
        }

        var user = authenticateUser(grant);
        var context = DefaultOAuth2TokenContext.builder()
                .registeredClient(client)
                .principal(user)
                .authorizationServerContext(AuthorizationServerContextHolder.getContext())
                .authorizedScopes(client.getScopes())
                .authorizationGrantType(PasswordGrantToken.PASSWORD_GRANT)
                .authorizationGrant(grant);
        var jwt = generate(context, OAuth2TokenType.ACCESS_TOKEN);
        var refreshToken = (OAuth2RefreshToken) generate(context, OAuth2TokenType.REFRESH_TOKEN);
        var accessToken = new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER,
                jwt.getTokenValue(), jwt.getIssuedAt(), jwt.getExpiresAt(), client.getScopes());

        authorizationService.save(authorization(client, user, jwt, accessToken, refreshToken));
        return new OAuth2AccessTokenAuthenticationToken(client, clientAuthentication, accessToken, refreshToken);
    }

    @Override
    public boolean supports(Class<?> authentication) {
        return PasswordGrantToken.class.isAssignableFrom(authentication);
    }

    private Authentication authenticateUser(PasswordGrantToken grant) {
        try {
            return userAuthentication.authenticate(
                    UsernamePasswordAuthenticationToken.unauthenticated(grant.username(), grant.password()));
        } catch (AuthenticationServiceException ex) {
            throw error(OAuth2ErrorCodes.TEMPORARILY_UNAVAILABLE);
        } catch (AuthenticationException ex) {
            throw error(OAuth2ErrorCodes.INVALID_GRANT);
        }
    }

    private OAuth2Token generate(DefaultOAuth2TokenContext.Builder context, OAuth2TokenType tokenType) {
        var token = tokenGenerator.generate(context.tokenType(tokenType).build());
        if (token == null) throw error(OAuth2ErrorCodes.SERVER_ERROR);
        return token;
    }

    private static OAuth2Authorization authorization(RegisteredClient client, Authentication user, OAuth2Token jwt,
                                                     OAuth2AccessToken accessToken, OAuth2RefreshToken refreshToken) {
        return OAuth2Authorization.withRegisteredClient(client)
                .principalName(user.getName())
                .authorizationGrantType(PasswordGrantToken.PASSWORD_GRANT)
                .authorizedScopes(client.getScopes())
                .attribute(Principal.class.getName(), user)
                .token(accessToken, metadata -> metadata.put(
                        OAuth2Authorization.Token.CLAIMS_METADATA_NAME, ((ClaimAccessor) jwt).getClaims()))
                .refreshToken(refreshToken)
                .build();
    }

    private static OAuth2ClientAuthenticationToken authenticatedClient(PasswordGrantToken grant) {
        if (grant.getPrincipal() instanceof OAuth2ClientAuthenticationToken client && client.isAuthenticated()) {
            return client;
        }
        throw error(OAuth2ErrorCodes.INVALID_CLIENT);
    }

    private static OAuth2AuthenticationException error(String code) {
        return new OAuth2AuthenticationException(code);
    }
}
