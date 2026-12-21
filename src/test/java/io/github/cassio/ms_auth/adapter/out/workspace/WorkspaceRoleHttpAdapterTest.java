package io.github.cassio.ms_auth.adapter.out.workspace;

import com.sun.net.httpserver.HttpServer;
import io.micrometer.observation.ObservationRegistry;
import io.github.cassio.ms_auth.config.WorkspaceManagementProperties;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.web.client.RestClientException;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class WorkspaceRoleHttpAdapterTest {

    private static final UUID WORKSPACE = UUID.fromString("7a1c0e2e-4d5b-4c8e-9f10-2b3c4d5e6f70");

    private HttpServer server;
    private WorkspaceRoleHttpAdapter sut;
    private String requestedPath;
    private String authorization;

    @BeforeEach
    void startServer() throws IOException {
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.start();
        sut = new WorkspaceRoleHttpAdapter(new WorkspaceManagementProperties(
                URI.create("http://localhost:" + server.getAddress().getPort() + "/users/v1"), Duration.ofSeconds(1)),
                ObservationRegistry.NOOP);
    }

    @AfterEach
    void stopServer() {
        server.stop(0);
    }

    @Test
    void shouldAskForTheRoleWithTheTokenOfTheUser() {
        respond(200, "{\"workspaceId\":\"" + WORKSPACE + "\",\"role\":\"EDITOR\"}");

        assertThat(sut.findRole(WORKSPACE, "user-token")).contains("EDITOR");
        assertThat(requestedPath).isEqualTo("/users/v1/workspaces/" + WORKSPACE + "/me");
        assertThat(authorization).isEqualTo("Bearer user-token");
    }

    @Test
    void shouldReturnEmptyWhenTheUserIsNotAMember() {
        respond(403, "{}");

        assertThat(sut.findRole(WORKSPACE, "user-token")).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(ints = {401, 404, 500})
    void shouldFailWhenTheAnswerIsUnexpected(int status) {
        respond(status, "{}");

        assertThatThrownBy(() -> sut.findRole(WORKSPACE, "user-token")).isInstanceOf(RestClientException.class);
    }

    @Test
    void shouldFailWhenTheServiceIsDown() {
        server.stop(0);

        assertThatThrownBy(() -> sut.findRole(WORKSPACE, "user-token")).isInstanceOf(RestClientException.class);
    }

    private void respond(int status, String body) {
        server.createContext("/", exchange -> {
            requestedPath = exchange.getRequestURI().getPath();
            authorization = exchange.getRequestHeaders().getFirst("Authorization");
            var bytes = body.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(status, bytes.length);
            exchange.getResponseBody().write(bytes);
            exchange.close();
        });
    }
}
