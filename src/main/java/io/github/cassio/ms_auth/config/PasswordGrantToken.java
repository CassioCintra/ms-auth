package io.github.cassio.ms_auth.config;

import lombok.EqualsAndHashCode;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationGrantAuthenticationToken;

import java.util.Map;

@EqualsAndHashCode(callSuper = true)
public class PasswordGrantToken extends OAuth2AuthorizationGrantAuthenticationToken {

    public static final AuthorizationGrantType PASSWORD_GRANT =
            new AuthorizationGrantType("urn:switchboard:params:oauth:grant-type:password");

    private final String username;
    private final transient String password;

    public PasswordGrantToken(Authentication client, String username, String password) {
        super(PASSWORD_GRANT, client, Map.of());
        this.username = username;
        this.password = password;
    }

    public String username() {
        return username;
    }

    public String password() {
        return password;
    }
}
