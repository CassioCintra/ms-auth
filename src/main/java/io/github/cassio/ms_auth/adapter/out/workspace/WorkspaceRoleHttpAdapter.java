package io.github.cassio.ms_auth.adapter.out.workspace;

import io.github.cassio.ms_auth.application.port.out.WorkspaceRoleRepository;
import io.github.cassio.ms_auth.config.WorkspaceManagementProperties;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.stereotype.Component;
import org.springframework.web.client.HttpClientErrorException;
import org.springframework.web.client.RestClient;

import java.util.Optional;
import java.util.UUID;

@Component
@EnableConfigurationProperties(WorkspaceManagementProperties.class)
public class WorkspaceRoleHttpAdapter implements WorkspaceRoleRepository {

    private final RestClient restClient;

    public WorkspaceRoleHttpAdapter(WorkspaceManagementProperties properties) {
        var requestFactory = new SimpleClientHttpRequestFactory();
        requestFactory.setConnectTimeout(properties.timeout());
        requestFactory.setReadTimeout(properties.timeout());
        this.restClient = RestClient.builder()
                .baseUrl(properties.url().toString())
                .requestFactory(requestFactory)
                .build();
    }

    @Override
    public Optional<String> findRole(UUID workspaceId, String userAccessToken) {
        try {
            return Optional.ofNullable(restClient.get()
                            .uri("/workspaces/{id}/me", workspaceId)
                            .headers(headers -> headers.setBearerAuth(userAccessToken))
                            .retrieve()
                            .body(UserRole.class))
                    .map(UserRole::role);
        } catch (HttpClientErrorException.Forbidden notAMember) {
            return Optional.empty();
        }
    }

    private record UserRole(String role) {}
}
