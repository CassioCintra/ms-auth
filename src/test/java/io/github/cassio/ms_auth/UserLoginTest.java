package io.github.cassio.ms_auth;

import com.jayway.jsonpath.JsonPath;
import io.github.cassio.ms_auth.application.port.in.CreateUserUseCase;
import io.github.cassio.ms_auth.application.port.in.CreateUserUseCase.CreateUserCommand;
import io.github.cassio.ms_auth.application.port.out.UserRepository;
import io.github.cassio.ms_auth.config.PasswordGrantToken;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Import;
import org.springframework.dao.QueryTimeoutException;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.testcontainers.junit.jupiter.Testcontainers;

import java.time.Duration;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.doThrow;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@Testcontainers(disabledWithoutDocker = true)
@Import(TestcontainersConfiguration.class)
class UserLoginTest {

    private static final String PASSWORD = "password-123";

    @Autowired MockMvc mockMvc;
    @Autowired CreateUserUseCase createUserUseCase;
    @Autowired JwtDecoder jwtDecoder;
    @Autowired JdbcTemplate jdbcTemplate;
    @MockitoSpyBean UserRepository userRepository;

    private String username;
    private String userId;

    @BeforeEach
    void createUser() {
        username = "user-" + UUID.randomUUID();
        userId = createUserUseCase.create(new CreateUserCommand(username, username + "@example.com", PASSWORD, "Ana Silva"))
                .id().toString();
    }

    @Test
    void shouldIssueTokensWithUserClaimsWhenUserLogsIn() throws Exception {
        var tokens = mockMvc.perform(login(username, PASSWORD))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.refresh_token").isNotEmpty())
                .andExpect(jsonPath("$.id_token").doesNotExist())
                .andReturn().getResponse().getContentAsString();

        var accessToken = jwtDecoder.decode(JsonPath.read(tokens, "$.access_token"));
        assertThat(accessToken.getSubject()).isEqualTo(userId);
        assertThat(accessToken.getClaimAsString("email")).isEqualTo(username + "@example.com");
        assertThat(accessToken.getClaimAsString("name")).isEqualTo("Ana Silva");
        assertThat(accessToken.getClaimAsStringList("scope")).containsExactlyInAnyOrder("profile", "email");
        assertThat(Duration.between(accessToken.getIssuedAt(), accessToken.getExpiresAt())).isEqualTo(Duration.ofMinutes(5));
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void shouldIdentifyTheUserWhenTheLoginIsMadeWithTheEmail(boolean upperCase) throws Exception {
        var email = username + "@example.com";

        var tokens = mockMvc.perform(login(upperCase ? email.toUpperCase() : email, PASSWORD))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();

        assertThat(jwtDecoder.decode(JsonPath.read(tokens, "$.access_token")).getSubject()).isEqualTo(userId);
    }

    @Test
    void shouldPreferTheOwnerOfTheEmailWhenSomeoneUsesItAsUsername() throws Exception {
        var email = UUID.randomUUID() + "@a.com";
        createUserUseCase.create(new CreateUserCommand("owner-" + UUID.randomUUID(), email, PASSWORD, "Owner"));
        createUserUseCase.create(new CreateUserCommand(email, "other-" + email, "other-password", "Other"));

        mockMvc.perform(login(email, PASSWORD)).andExpect(status().isOk());
        mockMvc.perform(login(email, "other-password")).andExpect(status().isBadRequest());
    }

    @Test
    void shouldKeepTheUserClaimsWhenTheTokenIsRenewed() throws Exception {
        var tokens = mockMvc.perform(login(username, PASSWORD)).andReturn().getResponse().getContentAsString();

        var renewed = mockMvc.perform(token("refresh_token")
                        .param("refresh_token", JsonPath.<String>read(tokens, "$.refresh_token")))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();

        var renewedToken = jwtDecoder.decode(JsonPath.read(renewed, "$.access_token"));
        assertThat(renewedToken.getSubject()).isEqualTo(userId);
        assertThat(renewedToken.getClaimAsString("email")).isEqualTo(username + "@example.com");
    }

    @Test
    void shouldAnswerTheSameWhenThePasswordIsWrongAndWhenTheUserDoesNotExistOrIsDisabled() throws Exception {
        var expected = "{\"error\":\"invalid_grant\"}";

        mockMvc.perform(login(username, "wrong-password")).andExpect(status().isBadRequest()).andExpect(content().json(expected));
        mockMvc.perform(login("nobody", PASSWORD)).andExpect(status().isBadRequest()).andExpect(content().json(expected));
        jdbcTemplate.update("UPDATE users SET enabled = false WHERE username = ?", username);
        mockMvc.perform(login(username, PASSWORD)).andExpect(status().isBadRequest()).andExpect(content().json(expected));
    }

    @Test
    void shouldNotBlameThePasswordWhenTheUserCannotBeRead() throws Exception {
        doThrow(new QueryTimeoutException("database is down")).when(userRepository).findByUsername(username);

        mockMvc.perform(login(username, PASSWORD)).andExpect(jsonPath("$.error").value("temporarily_unavailable"));
    }

    @Test
    void shouldRefuseTheLoginWhenTheClientIsNotAllowed() throws Exception {
        mockMvc.perform(credentials(post("/oauth2/token").with(httpBasic("order-service", "order-service-secret"))))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("unauthorized_client"));
    }

    @Test
    void shouldRefuseTheLoginWhenTheClientSecretIsMissingOrWrong() throws Exception {
        mockMvc.perform(credentials(post("/oauth2/token").accept(MediaType.APPLICATION_JSON).param("client_id", "bff-dashboard")))
                .andExpect(status().isUnauthorized());
        mockMvc.perform(credentials(post("/oauth2/token").with(httpBasic("bff-dashboard", "wrong-secret"))))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void shouldRefuseTheLoginWhenTheCredentialsAreIncompleteOrInTheAddress() throws Exception {
        mockMvc.perform(token(PasswordGrantToken.PASSWORD_GRANT.getValue()).param("username", username))
                .andExpect(jsonPath("$.error").value("invalid_request"));
        mockMvc.perform(post("/oauth2/token?password=" + PASSWORD).with(httpBasic("bff-dashboard", "bff-dashboard-secret"))
                        .param("grant_type", PasswordGrantToken.PASSWORD_GRANT.getValue())
                        .param("username", username))
                .andExpect(jsonPath("$.error").value("invalid_request"));
    }

    @Test
    void shouldNotStoreThePasswordInTheAuthorization() throws Exception {
        mockMvc.perform(login(username, PASSWORD)).andExpect(status().isOk());

        var attributes = jdbcTemplate.queryForObject(
                "SELECT attributes FROM oauth2_authorization WHERE principal_name = ?", String.class, userId);
        assertThat(attributes).doesNotContain("$2a$", PASSWORD);
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "/login",
            "/default-ui.css",
            "/oauth2/authorize?response_type=code&client_id=bff-dashboard&redirect_uri=http://evil.example/",
            "/connect/logout?client_id=bff-dashboard&post_logout_redirect_uri=http://evil.example/"
    })
    void shouldNotOfferALoginPage(String uri) throws Exception {
        mockMvc.perform(get(uri).accept(MediaType.TEXT_HTML))
                .andExpect(status().is4xxClientError())
                .andExpect(header().doesNotExist("Location"))
                .andExpect(content().string(""));
    }

    private static MockHttpServletRequestBuilder login(String username, String password) {
        return token(PasswordGrantToken.PASSWORD_GRANT.getValue()).param("username", username).param("password", password);
    }

    private MockHttpServletRequestBuilder credentials(MockHttpServletRequestBuilder request) {
        return request.param("grant_type", PasswordGrantToken.PASSWORD_GRANT.getValue())
                .param("username", username)
                .param("password", PASSWORD);
    }

    private static MockHttpServletRequestBuilder token(String grantType) {
        return post("/oauth2/token").with(httpBasic("bff-dashboard", "bff-dashboard-secret")).param("grant_type", grantType);
    }
}
