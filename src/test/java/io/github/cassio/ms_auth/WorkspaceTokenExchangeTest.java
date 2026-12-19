package io.github.cassio.ms_auth;

import com.jayway.jsonpath.JsonPath;
import io.github.cassio.ms_auth.application.port.in.CreateUserUseCase;
import io.github.cassio.ms_auth.application.port.in.CreateUserUseCase.CreateUserCommand;
import io.github.cassio.ms_auth.application.port.out.WorkspaceRoleRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.web.client.ResourceAccessException;
import org.springframework.web.util.UriComponentsBuilder;
import org.testcontainers.junit.jupiter.Testcontainers;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.Base64;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestBuilders.formLogin;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(properties = {
        "auth.bootstrap.confidential-clients.test-bff.secret=" + WorkspaceTokenExchangeTest.SECRET,
        "auth.bootstrap.confidential-clients.test-bff.redirect-uri=" + WorkspaceTokenExchangeTest.REDIRECT_URI,
        "auth.bootstrap.confidential-clients.test-bff.post-logout-redirect-uri=" + WorkspaceTokenExchangeTest.HOME_URI
})
@AutoConfigureMockMvc
@Testcontainers(disabledWithoutDocker = true)
@Import(TestcontainersConfiguration.class)
class WorkspaceTokenExchangeTest {

    static final String REDIRECT_URI = "http://localhost/callback";
    static final String HOME_URI = "http://localhost/";
    static final String SECRET = "test-bff-secret";
    private static final String CODE_VERIFIER = "a-code-verifier-with-at-least-forty-three-characters";
    private static final UUID WORKSPACE = UUID.fromString("7a1c0e2e-4d5b-4c8e-9f10-2b3c4d5e6f70");

    @Autowired MockMvc mockMvc;
    @Autowired CreateUserUseCase createUserUseCase;
    @Autowired JwtDecoder jwtDecoder;
    @MockitoBean WorkspaceRoleRepository workspaceRoleRepository;

    private MockHttpSession session;
    private String tokens;

    @BeforeEach
    void login() throws Exception {
        var username = "user-" + UUID.randomUUID();
        createUserUseCase.create(new CreateUserCommand(username, username + "@example.com", "password-123", "Ana Silva"));
        session = (MockHttpSession) mockMvc.perform(formLogin().user(username).password("password-123"))
                .andReturn().getRequest().getSession();
        tokens = body(token("authorization_code")
                .param("redirect_uri", REDIRECT_URI)
                .param("code", authorizationCode())
                .param("code_verifier", CODE_VERIFIER));
    }

    @Test
    void shouldIssueATokenWithTheWorkspaceAndTheRoleWhenTheUserIsAMember() throws Exception {
        when(workspaceRoleRepository.findRole(WORKSPACE, read("access_token"))).thenReturn(Optional.of("EDITOR"));

        var response = body(exchange(read("access_token")).param("audience", WORKSPACE.toString()));

        var identity = jwtDecoder.decode(read("access_token"));
        var workspaceToken = jwtDecoder.decode(JsonPath.read(response, "$.access_token"));
        assertThat(identity.getClaims()).doesNotContainKeys("workspace_id", "role");
        assertThat(workspaceToken.getSubject()).isEqualTo(identity.getSubject());
        assertThat(workspaceToken.getClaimAsString("email")).isEqualTo(identity.getClaimAsString("email"));
        assertThat(workspaceToken.getClaimAsString("workspace_id")).isEqualTo(WORKSPACE.toString());
        assertThat(workspaceToken.getClaimAsString("role")).isEqualTo("EDITOR");
        assertThat(lifetimeOf(workspaceToken)).isEqualTo(Duration.ofMinutes(5));
        assertThat(response).doesNotContain("refresh_token");
    }

    @Test
    void shouldDenyTheExchangeWhenTheUserIsNotAMember() throws Exception {
        when(workspaceRoleRepository.findRole(any(), any())).thenReturn(Optional.empty());

        expectError(exchange(read("access_token")).param("audience", WORKSPACE.toString()), "access_denied");
    }

    @Test
    void shouldDenyTheExchangeWhenTheRoleCannotBeChecked() throws Exception {
        when(workspaceRoleRepository.findRole(any(), any())).thenThrow(new ResourceAccessException("connection refused"));

        expectError(exchange(read("access_token")).param("audience", WORKSPACE.toString()), "temporarily_unavailable");
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "consul", "7a1c0e2e-4d5b-4c8e-9f10-2b3c4d5e6f70,8b2d1f3f-5e6c-4d9f-8a21-3c4d5e6f7081"})
    void shouldDenyTheExchangeWhenTheAudienceIsNotExactlyOneWorkspace(String audiences) throws Exception {
        var request = exchange(read("access_token"));
        if (!audiences.isEmpty()) request.param("audience", audiences.split(","));

        expectError(request, "invalid_target");
        verifyNoInteractions(workspaceRoleRepository);
    }

    @Test
    void shouldNotExchangeATokenThatAlreadyBelongsToAWorkspace() throws Exception {
        when(workspaceRoleRepository.findRole(any(), any())).thenReturn(Optional.of("ADMIN"));
        var response = body(exchange(read("access_token")).param("audience", WORKSPACE.toString()));

        expectError(exchange(JsonPath.read(response, "$.access_token")).param("audience", WORKSPACE.toString()), "invalid_request");
    }

    @Test
    void shouldRenewTheRefreshTokenOnEveryUse() throws Exception {
        var renewed = body(refresh(read("refresh_token")));

        assertThat(JsonPath.<String>read(renewed, "$.refresh_token")).isNotEqualTo(read("refresh_token"));
        expectError(refresh(read("refresh_token")), "invalid_grant");
    }

    @Test
    void shouldRejectTheClientWithoutItsSecret() throws Exception {
        mockMvc.perform(post("/oauth2/token")
                        .accept(MediaType.APPLICATION_JSON)
                        .param("grant_type", "refresh_token")
                        .param("client_id", "test-bff")
                        .param("refresh_token", read("refresh_token")))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void shouldEndTheSessionAndTheRenewalWhenTheUserLogsOut() throws Exception {
        when(workspaceRoleRepository.findRole(any(), any())).thenReturn(Optional.of("ADMIN"));

        mockMvc.perform(post("/oauth2/revoke").with(httpBasic("test-bff", SECRET)).param("token", read("refresh_token")))
                .andExpect(status().isOk());
        mockMvc.perform(get("/connect/logout").session(session)
                        .queryParam("id_token_hint", read("id_token"))
                        .queryParam("client_id", "test-bff")
                        .queryParam("post_logout_redirect_uri", HOME_URI))
                .andExpect(redirectedUrl(HOME_URI));

        assertThat(session.isInvalid()).isTrue();
        expectError(refresh(read("refresh_token")), "invalid_grant");
        expectError(exchange(read("access_token")).param("audience", WORKSPACE.toString()), "invalid_grant");
    }

    @Test
    @ExtendWith(OutputCaptureExtension.class)
    void shouldLogTheExchangeTheRevocationAndTheLogoutWithoutTheTokens(CapturedOutput output) throws Exception {
        when(workspaceRoleRepository.findRole(any(), any())).thenReturn(Optional.of("ADMIN"), Optional.empty());
        var username = jwtDecoder.decode(read("access_token")).getSubject();

        body(exchange(read("access_token")).param("audience", WORKSPACE.toString()));
        expectError(exchange(read("access_token")).param("audience", WORKSPACE.toString()), "access_denied");
        mockMvc.perform(post("/oauth2/revoke").with(httpBasic("test-bff", SECRET)).param("token", read("refresh_token")));
        mockMvc.perform(get("/connect/logout").session(session)
                .queryParam("id_token_hint", read("id_token")).queryParam("client_id", "test-bff"));

        assertThat(output)
                .contains("grantType=urn:ietf:params:oauth:grant-type:token-exchange, subject=" + username + ", workspaceId=" + WORKSPACE)
                .contains("Token refused [clientId=test-bff, grantType=urn:ietf:params:oauth:grant-type:token-exchange, error=access_denied]")
                .contains("Token revoked [clientId=test-bff]")
                .contains("Logout [username=" + username + "]")
                .doesNotContain(read("access_token"), read("refresh_token"), read("id_token"));
    }

    private String authorizationCode() throws Exception {
        var digest = MessageDigest.getInstance("SHA-256").digest(CODE_VERIFIER.getBytes(StandardCharsets.US_ASCII));
        var location = mockMvc.perform(get("/oauth2/authorize")
                        .session(session)
                        .accept(MediaType.TEXT_HTML)
                        .queryParam("response_type", "code")
                        .queryParam("client_id", "test-bff")
                        .queryParam("redirect_uri", REDIRECT_URI)
                        .queryParam("scope", "openid profile email")
                        .queryParam("code_challenge", Base64.getUrlEncoder().withoutPadding().encodeToString(digest))
                        .queryParam("code_challenge_method", "S256"))
                .andExpect(status().is3xxRedirection())
                .andReturn().getResponse().getRedirectedUrl();
        return UriComponentsBuilder.fromUriString(location).build().getQueryParams().getFirst("code");
    }

    private static MockHttpServletRequestBuilder token(String grantType) {
        return post("/oauth2/token").with(httpBasic("test-bff", SECRET)).param("grant_type", grantType);
    }

    private static MockHttpServletRequestBuilder exchange(String subjectToken) {
        return token("urn:ietf:params:oauth:grant-type:token-exchange")
                .param("subject_token", subjectToken)
                .param("subject_token_type", "urn:ietf:params:oauth:token-type:access_token");
    }

    private static MockHttpServletRequestBuilder refresh(String refreshToken) {
        return token("refresh_token").param("refresh_token", refreshToken);
    }

    private String body(MockHttpServletRequestBuilder request) throws Exception {
        return mockMvc.perform(request).andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
    }

    private ResultActions expectError(MockHttpServletRequestBuilder request, String error) throws Exception {
        return mockMvc.perform(request)
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value(error));
    }

    private String read(String field) {
        return JsonPath.read(tokens, "$." + field);
    }

    private static Duration lifetimeOf(Jwt jwt) {
        return Duration.between(jwt.getIssuedAt(), jwt.getExpiresAt());
    }
}
