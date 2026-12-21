package io.github.cassio.ms_auth;

import com.jayway.jsonpath.JsonPath;
import io.github.cassio.ms_auth.application.port.in.CreateUserUseCase;
import io.github.cassio.ms_auth.application.port.out.UserRepository;
import io.github.cassio.ms_auth.application.port.in.CreateUserUseCase.CreateUserCommand;
import io.github.cassio.ms_auth.config.PasswordGrantToken;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.testcontainers.junit.jupiter.Testcontainers;

import java.util.List;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

@SpringBootTest
@AutoConfigureMockMvc
@Testcontainers(disabledWithoutDocker = true)
@Import(TestcontainersConfiguration.class)
@ExtendWith(OutputCaptureExtension.class)
class AuthenticationLogTest {

    private static final String PASSWORD = "password-123";
    private static final String CLIENT = "order-service";
    private static final String CLIENT_SECRET = "order-service-secret";

    @Autowired MockMvc mockMvc;
    @Autowired CreateUserUseCase createUserUseCase;
    @Autowired UserRepository userRepository;

    @Test
    void shouldIdentifyRequestsHandledBySpringSecurity(CapturedOutput output) throws Exception {
        mockMvc.perform(get("/oauth2/authorize").header("X-Correlator", "trace-login"));
        mockMvc.perform(clientCredentials(CLIENT_SECRET).header("X-Correlator", "trace-token"));

        assertThat(output)
            .containsPattern("\\[trace-login] .* → GET /oauth2/authorize")
            .containsPattern("\\[trace-login] .* ← GET /oauth2/authorize \\[Status:4")
            .containsPattern("\\[trace-token] .* Access token issued")
            .containsPattern("\\[trace-token] .* ← POST /oauth2/token \\[Status:200");
    }

    @Test
    void shouldLogTheLoginWithTheUserId(CapturedOutput output) throws Exception {
        var username = createUser();
        var userId = userIdOf(username);

        mockMvc.perform(login(username, PASSWORD));

        assertThat(output).contains("Login succeeded [userId=" + userId + "]")
            .doesNotContain(PASSWORD, "Login succeeded [username=");
    }

    @Test
    void shouldLogTheRefusedLoginWithoutThePassword(CapturedOutput output) throws Exception {
        var username = createUser();

        mockMvc.perform(login(username, "wrong-password"));

        assertThat(output)
            .contains("Login refused [error=BadCredentialsException]")
            .doesNotContain("Login succeeded", "wrong-password", "Login refused [username=");
    }

    @Test
    void shouldNotLogTheEmailWhenTheLoginIsRefused(CapturedOutput output) throws Exception {
        mockMvc.perform(login("someone@example.com", "wrong-password"));

        assertThat(output)
            .contains("Login refused [error=BadCredentialsException]")
            .doesNotContain("someone@example.com");
    }

    @Test
    void shouldNotLetTheUsernameForgeALogLine(CapturedOutput output) throws Exception {
        mockMvc.perform(login("ana\nLogin succeeded [username=admin]", "wrong-password"));

        assertThat(output.toString().lines()).noneMatch(line -> line.startsWith("Login succeeded"));
        assertThat(output).contains("Login refused");
    }

    @Test
    void shouldLogTheIssuedTokenWithoutItsContent(CapturedOutput output) throws Exception {
        var response = mockMvc.perform(clientCredentials(CLIENT_SECRET)).andReturn().getResponse().getContentAsString();

        assertThat(output)
            .containsPattern("Access token issued \\[clientId=order-service, grantType=client_credentials, subject=order-service, "
                + "workspaceId=\\S{36}, scopes=\\[flags:read]]")
            .doesNotContain(CLIENT_SECRET, JsonPath.<String>read(response, "$.access_token"));
    }

    @Test
    void shouldLogTheClientWithAWrongSecret(CapturedOutput output) throws Exception {
        mockMvc.perform(clientCredentials("wrong-secret"));

        assertThat(output)
            .contains("Client authentication refused [clientId=order-service, error=invalid_client]")
            .containsOnlyOnce("Client authentication refused")
            .doesNotContain("wrong-secret");
    }

    @Test
    void shouldLogTheRefusedToken(CapturedOutput output) throws Exception {
        mockMvc.perform(post("/oauth2/token").with(httpBasic("bff-dashboard", "bff-dashboard-secret"))
            .param("grant_type", "refresh_token")
            .param("refresh_token", "unknown-refresh-token"));

        assertThat(output)
            .contains("Token refused [clientId=bff-dashboard, grantType=refresh_token, error=invalid_grant]")
            .containsOnlyOnce("Token refused")
            .doesNotContain("unknown-refresh-token");
    }

    @Test
    void shouldLogTheNewUserByIdOnly(CapturedOutput output) {
        var username = createUser();

        assertThat(output).contains("User persisted [userId=" + userIdOf(username))
            .doesNotContain("@example.com", username);
    }

    @Test
    void shouldTellTheWholeStoryOfTheRequest(CapturedOutput output) throws Exception {
        var username = "user-" + UUID.randomUUID();

        mockMvc.perform(post("/auth/register").header("X-Correlator", "trace-register")
            .contentType(MediaType.APPLICATION_JSON)
            .content("""
                {"username": "%s", "email": "%s@example.com", "password": "password-123", "fullName": "Ana Silva"}
                """.formatted(username, username)));

        var userId = userIdOf(username);
        assertThat(messagesOf(output, "trace-register"))
            .startsWith(
                "→ POST /auth/register",
                "Registering user",
                "Checking username and e-mail availability",
                "User persisted [userId=" + userId + ", roles=[ROLE_USER]]",
                "User registered [userId=" + userId + "]")
            .noneMatch(message -> message.contains(username))
            .last().asString().startsWith("← POST /auth/register [Status:201");
    }

    private static List<String> messagesOf(CapturedOutput output, String correlator) {
        return output.toString().lines()
            .filter(line -> line.contains("[" + correlator + "]"))
            .map(line -> line.substring(line.indexOf(" - ") + 3))
            .toList();
    }

    private String userIdOf(String username) {
        return userRepository.findByUsername(username).orElseThrow().id().toString();
    }

    private String createUser() {
        var username = "user-" + UUID.randomUUID();
        createUserUseCase.create(new CreateUserCommand(username, username + "@example.com", PASSWORD, "Ana Silva"));
        return username;
    }

    private static MockHttpServletRequestBuilder login(String username, String password) {
        return post("/oauth2/token").with(httpBasic("bff-dashboard", "bff-dashboard-secret"))
            .param("grant_type", PasswordGrantToken.PASSWORD_GRANT.getValue())
            .param("username", username)
            .param("password", password);
    }

    private static MockHttpServletRequestBuilder clientCredentials(String secret) {
        return post("/oauth2/token").with(httpBasic(CLIENT, secret))
            .param("grant_type", "client_credentials")
            .param("scope", "flags:read");
    }
}
