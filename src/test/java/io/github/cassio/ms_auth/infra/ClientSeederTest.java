package io.github.cassio.ms_auth.infra;

import io.github.cassio.ms_auth.TestcontainersConfiguration;
import io.github.cassio.ms_auth.config.PasswordGrantToken;
import io.github.cassio.ms_auth.config.TokenCustomizerConfig;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.testcontainers.junit.jupiter.Testcontainers;

import static org.assertj.core.api.Assertions.assertThat;

@Testcontainers(disabledWithoutDocker = true)
@Import(TestcontainersConfiguration.class)
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.NONE, properties = {
    "auth.bootstrap.machine-clients.billing-service.secret=configured-secret",
    "auth.bootstrap.machine-clients.billing-service.scopes=flags:read,audit:read",
    "auth.bootstrap.machine-clients.billing-service.workspace-id=7a1c0e2e-4d5b-4c8e-9f10-2b3c4d5e6f70",
    "auth.bootstrap.machine-clients.no-secret-service.secret=",
    "auth.bootstrap.machine-clients.no-secret-service.scopes=flags:read",
    "auth.bootstrap.confidential-clients.web-app.secret=web-app-secret"
})
class ClientSeederTest {

    @MockitoBean
    JwtDecoder jwtDecoder;

    @Autowired
    ClientSeeder seeder;

    @Autowired
    RegisteredClientRepository repository;

    @Autowired
    PasswordEncoder passwordEncoder;

    @Test
    void shouldRegisterTheConfiguredClientsOnStartup() {
        var machine = repository.findByClientId("billing-service");
        assertThat(machine).isNotNull();
        assertThat(passwordEncoder.matches("configured-secret", machine.getClientSecret())).isTrue();
        assertThat(machine.getScopes()).containsExactlyInAnyOrder("flags:read", "audit:read");
        assertThat(machine.getAuthorizationGrantTypes()).containsExactly(AuthorizationGrantType.CLIENT_CREDENTIALS);
        assertThat(machine.getClientSettings().<String>getSetting(TokenCustomizerConfig.WORKSPACE_ID_SETTING))
                .isEqualTo("7a1c0e2e-4d5b-4c8e-9f10-2b3c4d5e6f70");

        var confidential = repository.findByClientId("web-app");
        assertThat(confidential.getClientAuthenticationMethods()).containsExactly(ClientAuthenticationMethod.CLIENT_SECRET_BASIC);
        assertThat(confidential.getAuthorizationGrantTypes()).containsExactlyInAnyOrder(
                PasswordGrantToken.PASSWORD_GRANT, AuthorizationGrantType.REFRESH_TOKEN, AuthorizationGrantType.TOKEN_EXCHANGE);
        assertThat(confidential.getScopes()).containsExactlyInAnyOrder("profile", "email");
    }

    @Test
    void shouldSkipMachineClientsWithoutSecret() {
        assertThat(repository.findByClientId("no-secret-service")).isNull();
    }

    @Test
    void shouldUpdateAnExistingClientToMatchTheConfiguration() {
        var existing = repository.findByClientId("billing-service");
        repository.save(RegisteredClient.from(existing)
                .clientSecret(passwordEncoder.encode("old-secret"))
                .scopes(scopes -> {
                    scopes.clear();
                    scopes.add("users:admin");
                })
                .build());
        var loginPageClient = repository.findByClientId("web-app");
        repository.save(RegisteredClient.from(loginPageClient)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri("http://old/callback")
                .postLogoutRedirectUri("http://old/")
                .scope("openid")
                .build());

        seeder.seed();

        var updated = repository.findByClientId("billing-service");
        assertThat(updated.getId()).isEqualTo(existing.getId());
        assertThat(passwordEncoder.matches("configured-secret", updated.getClientSecret())).isTrue();
        assertThat(passwordEncoder.matches("old-secret", updated.getClientSecret())).isFalse();
        assertThat(updated.getScopes()).containsExactlyInAnyOrder("flags:read", "audit:read");
        var confidential = repository.findByClientId("web-app");
        assertThat(confidential.getAuthorizationGrantTypes()).doesNotContain(AuthorizationGrantType.AUTHORIZATION_CODE);
        assertThat(confidential.getRedirectUris()).isEmpty();
        assertThat(confidential.getPostLogoutRedirectUris()).isEmpty();
        assertThat(confidential.getScopes()).doesNotContain("openid");
    }
}
