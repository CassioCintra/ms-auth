package io.github.cassio.ms_auth.infra;

import lombok.extern.slf4j.Slf4j;
import org.springframework.context.event.EventListener;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.authentication.event.AbstractAuthenticationFailureEvent;
import org.springframework.security.authentication.event.AuthenticationFailureProviderNotFoundEvent;
import org.springframework.security.authentication.event.AuthenticationSuccessEvent;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationGrantAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2TokenRevocationAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.oidc.authentication.OidcLogoutAuthenticationToken;
import org.springframework.stereotype.Component;

@Slf4j
@Component
public class AuthenticationEventLogger {

    @EventListener
    void onSuccess(AuthenticationSuccessEvent event) {
        switch (event.getAuthentication()) {
            case UsernamePasswordAuthenticationToken login ->
                log.info("Login succeeded [username={}]", singleLine(login.getName()));
            case OAuth2TokenRevocationAuthenticationToken revocation ->
                log.info("Token revoked [clientId={}]", singleLine(revocation.getName()));
            case OidcLogoutAuthenticationToken logout when logout.getIdToken() != null ->
                log.info("Logout [username={}]", singleLine(logout.getIdToken().getSubject()));
            default -> { }
        }
    }

    @EventListener
    void onFailure(AbstractAuthenticationFailureEvent event) {
        if (event instanceof AuthenticationFailureProviderNotFoundEvent) return;

        var error = errorOf(event.getException());
        switch (event.getAuthentication()) {
            case UsernamePasswordAuthenticationToken login ->
                log.warn("Login refused [username={}, error={}]", singleLine(login.getName()), error);
            case OAuth2ClientAuthenticationToken client ->
                log.warn("Client authentication refused [clientId={}, error={}]", singleLine(client.getName()), error);
            case OAuth2AuthorizationGrantAuthenticationToken grant ->
                log.warn("Token refused [clientId={}, grantType={}, error={}]",
                    singleLine(grant.getName()), grant.getGrantType().getValue(), error);
            default -> log.warn("Request refused [error={}]", error);
        }
    }

    private static String errorOf(AuthenticationException exception) {
        if (exception instanceof OAuth2AuthenticationException oauth2) {
            return singleLine(oauth2.getError().getErrorCode());
        }
        return exception.getClass().getSimpleName();
    }

    private static String singleLine(String value) {
        return value == null ? "" : value.replaceAll("\\R", "_");
    }
}
