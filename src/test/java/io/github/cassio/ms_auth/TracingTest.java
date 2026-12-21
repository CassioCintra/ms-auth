package io.github.cassio.ms_auth;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.micrometer.tracing.test.autoconfigure.AutoConfigureTracing;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Import;
import org.springframework.test.web.servlet.MockMvc;
import org.testcontainers.junit.jupiter.Testcontainers;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;

@SpringBootTest
@AutoConfigureMockMvc
@AutoConfigureTracing
@Testcontainers(disabledWithoutDocker = true)
@Import(TestcontainersConfiguration.class)
@ExtendWith(OutputCaptureExtension.class)
class TracingTest {

    static final String TRACE_ID = "4bf92f3577b34da6a3ce929d0e0e4736";

    @Autowired MockMvc mockMvc;

    @Test
    void shouldLogTheTraceOfTheCaller(CapturedOutput output) throws Exception {
        mockMvc.perform(get("/auth/users").header("traceparent", "00-" + TRACE_ID + "-00f067aa0ba902b7-01"));

        assertThat(output).contains("[" + TRACE_ID + "] INFO  CorrelatorFilter - ← GET");
    }
}
