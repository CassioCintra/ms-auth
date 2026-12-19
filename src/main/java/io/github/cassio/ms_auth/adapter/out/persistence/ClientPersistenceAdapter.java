package io.github.cassio.ms_auth.adapter.out.persistence;

import io.github.cassio.ms_auth.config.TokenCustomizerConfig;
import io.github.cassio.ms_auth.domain.client.Client;
import io.github.cassio.ms_auth.application.port.out.ClientRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.stereotype.Component;

@Slf4j
@Component
@RequiredArgsConstructor
public class ClientPersistenceAdapter implements ClientRepository {

    private final RegisteredClientRepository registeredClientRepository;
    private final JdbcTemplate jdbcTemplate;

    @Override
    public void save(Client client) {
        log.debug("Persisting OAuth2 client [clientId={}, grantTypes={}, scopes={}, pkce={}]",
            client.clientId(), client.grantTypes(), client.scopes(), client.requireProofKey());

        var builder = RegisteredClient.withId(client.id())
            .clientId(client.clientId())
            .clientSecret(client.encodedSecret())
            .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
            .clientSettings(settingsOf(client));

        client.grantTypes().stream()
            .map(AuthorizationGrantType::new)
            .forEach(builder::authorizationGrantType);

        client.scopes().forEach(builder::scope);
        client.redirectUris().forEach(builder::redirectUri);

        registeredClientRepository.save(builder.build());
        log.debug("OAuth2 client persisted [clientId={}, id={}]", client.clientId(), client.id());
    }

    private static ClientSettings settingsOf(Client client) {
        var settings = ClientSettings.builder().requireProofKey(client.requireProofKey());
        if (client.workspaceId() != null) {
            settings.setting(TokenCustomizerConfig.WORKSPACE_ID_SETTING, client.workspaceId().toString());
        }
        return settings.build();
    }

    @Override
    public void updateSecret(String clientId, String encodedSecret) {
        registeredClientRepository.save(RegisteredClient.from(registeredClientRepository.findByClientId(clientId))
            .clientSecret(encodedSecret)
            .build());
    }

    @Override
    public boolean exists(String clientId) {
        return registeredClientRepository.findByClientId(clientId) != null;
    }

    @Override
    public void deleteByClientId(String clientId) {
        log.debug("Deleting OAuth2 client [clientId={}]", clientId);
        int rows = jdbcTemplate.update(
            "DELETE FROM oauth2_registered_client WHERE client_id = ?", clientId);
        log.debug("OAuth2 client deleted [clientId={}, rows={}]", clientId, rows);
    }
}
