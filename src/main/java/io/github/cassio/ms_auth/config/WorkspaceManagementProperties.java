package io.github.cassio.ms_auth.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.net.URI;
import java.time.Duration;

@ConfigurationProperties(prefix = "auth.workspace-management")
public record WorkspaceManagementProperties(URI url, Duration timeout) {}
