package io.github.cassio.ms_auth;

import com.jayway.jsonpath.JsonPath;
import io.github.cassio.ms_auth.application.port.in.CreateUserUseCase;
import io.github.cassio.ms_auth.application.port.in.CreateUserUseCase.CreateUserCommand;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.web.util.UriComponentsBuilder;
import org.testcontainers.junit.jupiter.Testcontainers;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestBuilders.formLogin;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(properties = "auth.bootstrap.pkce-clients.web-app.redirect-uri=" + UserLoginTest.REDIRECT_URI)
@AutoConfigureMockMvc
@Testcontainers(disabledWithoutDocker = true)
@Import(TestcontainersConfiguration.class)
class UserLoginTest {

    static final String REDIRECT_URI = "http://localhost/callback";
    private static final String CODE_VERIFIER = "a-code-verifier-with-at-least-forty-three-characters";

    @Autowired MockMvc mockMvc;
    @Autowired CreateUserUseCase createUserUseCase;
    @Autowired JwtDecoder jwtDecoder;
    @Autowired JdbcTemplate jdbcTemplate;

    @Test
    void shouldIssueTokensWithUserClaimsWhenUserLogsIn() throws Exception {
        createUserUseCase.create(new CreateUserCommand("ana", "ana@example.com", "password-123", "Ana Silva"));

        var tokens = exchange(authorizationCodeFor("ana", "password-123"));

        var accessToken = jwtDecoder.decode(JsonPath.read(tokens, "$.access_token"));
        assertThat(accessToken.getSubject()).isEqualTo("ana");
        assertThat(accessToken.getClaimAsString("email")).isEqualTo("ana@example.com");
        assertThat(accessToken.getClaimAsString("name")).isEqualTo("Ana Silva");
    }

    @Test
    void shouldNotStoreThePasswordHashInTheAuthorization() throws Exception {
        createUserUseCase.create(new CreateUserCommand("bob", "bob@example.com", "password-123", "Bob Souza"));

        authorizationCodeFor("bob", "password-123");

        var attributes = jdbcTemplate.queryForObject(
                "SELECT attributes FROM oauth2_authorization WHERE principal_name = 'bob'", String.class);
        assertThat(attributes).doesNotContain("$2a$");
    }

    private String authorizationCodeFor(String username, String password) throws Exception {
        var session = (MockHttpSession) mockMvc.perform(formLogin().user(username).password(password))
                .andReturn().getRequest().getSession();
        var location = mockMvc.perform(get("/oauth2/authorize")
                        .session(session)
                        .accept(MediaType.TEXT_HTML)
                        .queryParam("response_type", "code")
                        .queryParam("client_id", "web-app")
                        .queryParam("redirect_uri", REDIRECT_URI)
                        .queryParam("scope", "openid profile email")
                        .queryParam("code_challenge", codeChallenge())
                        .queryParam("code_challenge_method", "S256"))
                .andExpect(status().is3xxRedirection())
                .andReturn().getResponse().getRedirectedUrl();
        return UriComponentsBuilder.fromUriString(location).build().getQueryParams().getFirst("code");
    }

    private String exchange(String code) throws Exception {
        return mockMvc.perform(post("/oauth2/token")
                        .param("grant_type", "authorization_code")
                        .param("client_id", "web-app")
                        .param("redirect_uri", REDIRECT_URI)
                        .param("code", code)
                        .param("code_verifier", CODE_VERIFIER))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
    }

    private static String codeChallenge() throws Exception {
        var digest = MessageDigest.getInstance("SHA-256").digest(CODE_VERIFIER.getBytes(StandardCharsets.US_ASCII));
        return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
    }
}
