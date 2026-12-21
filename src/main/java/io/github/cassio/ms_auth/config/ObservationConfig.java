package io.github.cassio.ms_auth.config;

import io.micrometer.observation.ObservationPredicate;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.server.observation.ServerRequestObservationContext;

@Configuration
public class ObservationConfig {

    @Bean
    ObservationPredicate skipMonitoringRequests() {
        return (name, context) -> !(context instanceof ServerRequestObservationContext server
                && server.getCarrier().getRequestURI().startsWith(server.getCarrier().getContextPath() + "/actuator/"));
    }

    @Bean
    ObservationPredicate skipSecurityOutsideRequests() {
        return (name, context) -> !(name.startsWith("spring.security.") && context.getParentObservation() == null);
    }
}
