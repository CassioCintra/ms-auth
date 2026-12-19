package io.github.cassio.ms_auth.adapter.in.web.filter;

import jakarta.servlet.ServletException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.slf4j.MDC;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class CorrelatorFilterTest {

    CorrelatorFilter sut;

    @BeforeEach
    void setUp() {
        sut = new CorrelatorFilter();
    }

    @Test
    void shouldGenerateCorrelatorWhenHeaderIsAbsent() throws Exception {
        var request = new MockHttpServletRequest();
        var response = new MockHttpServletResponse();

        sut.doFilterInternal(request, response, new MockFilterChain());

        assertThat(response.getHeader(CorrelatorFilter.HEADER)).isNotBlank();
    }

    @Test
    void shouldReuseCorrelatorFromIncomingHeader() throws Exception {
        var request = new MockHttpServletRequest();
        request.addHeader(CorrelatorFilter.HEADER, "my-trace-id");
        var response = new MockHttpServletResponse();

        sut.doFilterInternal(request, response, new MockFilterChain());

        assertThat(response.getHeader(CorrelatorFilter.HEADER)).isEqualTo("my-trace-id");
    }

    @Test
    void shouldClearMdcAfterRequest() throws Exception {
        var request = new MockHttpServletRequest();
        var response = new MockHttpServletResponse();

        sut.doFilterInternal(request, response, new MockFilterChain());

        assertThat(MDC.get(CorrelatorFilter.MDC_KEY)).isNull();
    }

    @Test
    void shouldPutCorrelatorInMdcDuringRequest() throws Exception {
        var request = new MockHttpServletRequest();
        request.addHeader(CorrelatorFilter.HEADER, "trace-123");
        var capturedMdcValue = new String[1];

        sut.doFilterInternal(request, new MockHttpServletResponse(), (req, res) ->
            capturedMdcValue[0] = MDC.get(CorrelatorFilter.MDC_KEY));

        assertThat(capturedMdcValue[0]).isEqualTo("trace-123");
    }

    @Test
    @ExtendWith(OutputCaptureExtension.class)
    void shouldNotLogHealthChecks(CapturedOutput output) throws Exception {
        sut.doFilter(requestTo("/actuator/health"), new MockHttpServletResponse(), new MockFilterChain());

        assertThat(output).doesNotContain("/actuator/health");
    }

    @ParameterizedTest
    @ValueSource(strings = {"/any/actuator/health", "/actuator/health/other", "/any"})
    @ExtendWith(OutputCaptureExtension.class)
    void shouldLogOtherRequests(String uri, CapturedOutput output) throws Exception {
        sut.doFilter(requestTo(uri), new MockHttpServletResponse(), new MockFilterChain());

        assertThat(output).contains("→ GET " + uri, "← GET " + uri);
    }

    @Test
    @ExtendWith(OutputCaptureExtension.class)
    void shouldNotLogTheIdToken(CapturedOutput output) throws Exception {
        var request = requestTo("/connect/logout");
        request.setQueryString("id_token_hint=header.payload.signature&client_id=bff-dashboard");

        sut.doFilter(request, new MockHttpServletResponse(), new MockFilterChain());

        assertThat(output).contains("client_id=bff-dashboard").doesNotContain("header.payload.signature");
    }

    @Test
    void shouldNotHideFailures() {
        var failure = new ServletException("failure");

        assertThatThrownBy(() -> sut.doFilter(requestTo("/any"), new MockHttpServletResponse(), (request, response) -> {
            throw failure;
        })).isSameAs(failure);
    }

    private static MockHttpServletRequest requestTo(String uri) {
        var request = new MockHttpServletRequest("GET", uri);
        request.setContextPath("");
        return request;
    }
}
