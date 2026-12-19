package io.github.cassio.ms_auth;

import com.jayway.jsonpath.JsonPath;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.testcontainers.junit.jupiter.Testcontainers;

import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(properties = {
        "auth.bootstrap.machine-clients.ms-workspace-management.secret=workspace-secret",
        "auth.bootstrap.machine-clients.order-service.secret=order-secret"
})
@AutoConfigureMockMvc
@Testcontainers(disabledWithoutDocker = true)
@Import(TestcontainersConfiguration.class)
class ApplicationClientTest {

    private final String clientId = "app-" + UUID.randomUUID();
    private final UUID workspace = UUID.randomUUID();

    @Autowired MockMvc mockMvc;
    @Autowired JwtDecoder jwtDecoder;
    @Autowired JdbcTemplate jdbcTemplate;

    @Test
    void shouldCreateAnApplicationThatOnlyReadsFlagsOfItsWorkspace() throws Exception {
        var secret = createApplication();

        var token = jwtDecoder.decode(accessToken(clientId, secret, "flags:read"));

        assertThat(token.getSubject()).isEqualTo(clientId);
        assertThat(token.getClaimAsString("workspace_id")).isEqualTo(workspace.toString());
        assertThat(token.getAudience()).containsExactly("consul");
        requestToken(clientId, secret, "flags:write").andExpect(status().isBadRequest());
        requestToken(clientId, secret, "applications:manage").andExpect(status().isBadRequest());
    }

    @Test
    void shouldStoreOnlyTheHashOfTheSecret() throws Exception {
        var secret = createApplication();

        var stored = jdbcTemplate.queryForObject(
                "SELECT client_secret FROM oauth2_registered_client WHERE client_id = ?", String.class, clientId);

        assertThat(secret).hasSizeGreaterThanOrEqualTo(40);
        assertThat(stored).startsWith("$2a$").doesNotContain(secret);
    }

    @Test
    void shouldInvalidateThePreviousSecretWhenANewOneIsGenerated() throws Exception {
        var previous = createApplication();

        var current = JsonPath.<String>read(mockMvc.perform(asWorkspaceManagement(
                        post("/internal/applications/{clientId}/secret", clientId)))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString(), "$.clientSecret");

        requestToken(clientId, previous, "flags:read").andExpect(status().isUnauthorized());
        assertThat(jwtDecoder.decode(accessToken(clientId, current, "flags:read")).getClaimAsString("workspace_id"))
                .isEqualTo(workspace.toString());
    }

    @Test
    void shouldStopIssuingTokensWhenTheApplicationIsRevoked() throws Exception {
        var secret = createApplication();
        accessToken(clientId, secret, "flags:read");

        mockMvc.perform(asWorkspaceManagement(delete("/internal/applications/{clientId}", clientId)))
                .andExpect(status().isNoContent());

        requestToken(clientId, secret, "flags:read").andExpect(status().isUnauthorized());
        mockMvc.perform(asWorkspaceManagement(delete("/internal/applications/{clientId}", clientId)))
                .andExpect(status().isNotFound());
    }

    @ParameterizedTest
    @ValueSource(strings = {"bff-dashboard", "order-service", "app-x"})
    void shouldNotTouchClientsThatAreNotApplications(String otherClient) throws Exception {
        mockMvc.perform(asWorkspaceManagement(delete("/internal/applications/{clientId}", otherClient)))
                .andExpect(status().isBadRequest());
        mockMvc.perform(asWorkspaceManagement(post("/internal/applications/{clientId}/secret", otherClient)))
                .andExpect(status().isBadRequest());
        create(asWorkspaceManagement(post("/internal/applications")), otherClient).andExpect(status().isBadRequest());
    }

    @Test
    void shouldRejectCallersWithoutTheInternalScope() throws Exception {
        var applicationToken = accessToken("order-service", "order-secret", "flags:read");
        var usersToken = accessToken("ms-workspace-management", "workspace-secret", "users:admin");

        for (var token : new String[]{applicationToken, usersToken}) {
            create(post("/internal/applications").header("Authorization", "Bearer " + token), clientId)
                    .andExpect(status().isForbidden());
            mockMvc.perform(delete("/internal/applications/{clientId}", clientId).header("Authorization", "Bearer " + token))
                    .andExpect(status().isForbidden());
        }
    }

    private String createApplication() throws Exception {
        var response = create(asWorkspaceManagement(post("/internal/applications")), clientId)
                .andExpect(status().isCreated())
                .andReturn().getResponse().getContentAsString();
        return JsonPath.read(response, "$.clientSecret");
    }

    private ResultActions create(MockHttpServletRequestBuilder request, String id) throws Exception {
        return mockMvc.perform(request.contentType(MediaType.APPLICATION_JSON)
                .content("{\"clientId\":\"" + id + "\",\"workspaceId\":\"" + workspace + "\"}"));
    }

    private MockHttpServletRequestBuilder asWorkspaceManagement(MockHttpServletRequestBuilder request) throws Exception {
        return request.header("Authorization",
                "Bearer " + accessToken("ms-workspace-management", "workspace-secret", "applications:manage"));
    }

    private String accessToken(String client, String secret, String scope) throws Exception {
        return JsonPath.read(requestToken(client, secret, scope)
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString(), "$.access_token");
    }

    private ResultActions requestToken(String client, String secret, String scope) throws Exception {
        return mockMvc.perform(post("/oauth2/token").with(httpBasic(client, secret))
                .accept(MediaType.APPLICATION_JSON)
                .param("grant_type", "client_credentials")
                .param("scope", scope));
    }
}
