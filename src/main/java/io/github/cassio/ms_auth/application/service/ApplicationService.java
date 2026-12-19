package io.github.cassio.ms_auth.application.service;

import io.github.cassio.ms_auth.application.port.in.ManageApplicationUseCase;
import io.github.cassio.ms_auth.application.port.out.ClientRepository;
import io.github.cassio.ms_auth.domain.client.Client;
import io.github.cassio.ms_auth.domain.client.ClientNotFoundException;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import java.security.SecureRandom;
import java.util.Base64;
import java.util.List;
import java.util.UUID;

@Slf4j
@Service
@RequiredArgsConstructor
public class ApplicationService implements ManageApplicationUseCase {

    private static final int SECRET_BYTES = 32;
    private static final List<String> GRANT_TYPES = List.of("client_credentials");
    private static final List<String> SCOPES = List.of("flags:read");

    private final SecureRandom secureRandom = new SecureRandom();
    private final ClientRepository clientRepository;
    private final PasswordEncoder passwordEncoder;

    @Override
    public String create(CreateApplicationCommand command) {
        String secret = newSecret();
        clientRepository.save(new Client(UUID.randomUUID().toString(), command.clientId(),
                passwordEncoder.encode(secret), GRANT_TYPES, SCOPES, List.of(), false, command.workspaceId()));
        log.debug("Application client persisted [clientId={}, workspaceId={}]", command.clientId(), command.workspaceId());
        return secret;
    }

    @Override
    public String renewSecret(String clientId) {
        requireClient(clientId);
        String secret = newSecret();
        clientRepository.updateSecret(clientId, passwordEncoder.encode(secret));
        log.debug("Application client secret replaced [clientId={}]", clientId);
        return secret;
    }

    @Override
    public void revoke(String clientId) {
        requireClient(clientId);
        clientRepository.deleteByClientId(clientId);
        log.debug("Application client deleted [clientId={}]", clientId);
    }

    private void requireClient(String clientId) {
        if (!clientRepository.exists(clientId)) throw new ClientNotFoundException(clientId);
    }

    private String newSecret() {
        byte[] bytes = new byte[SECRET_BYTES];
        secureRandom.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }
}
