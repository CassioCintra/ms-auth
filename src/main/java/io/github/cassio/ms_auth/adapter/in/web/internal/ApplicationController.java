package io.github.cassio.ms_auth.adapter.in.web.internal;

import io.github.cassio.ms_auth.application.port.in.ManageApplicationUseCase;
import io.github.cassio.ms_auth.application.port.in.ManageApplicationUseCase.CreateApplicationCommand;
import io.swagger.v3.oas.annotations.Hidden;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

import java.util.UUID;

@Hidden
@RestController
@RequestMapping("/internal/applications")
@RequiredArgsConstructor
public class ApplicationController {

    private static final String APPLICATION_CLIENT_ID = "app-[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}";

    private final ManageApplicationUseCase manageApplicationUseCase;

    public record CreateApplicationRequest(
            @NotNull @Pattern(regexp = APPLICATION_CLIENT_ID) String clientId,
            @NotNull UUID workspaceId) {}

    public record SecretResponse(String clientSecret) {}

    @PostMapping
    @ResponseStatus(HttpStatus.CREATED)
    public SecretResponse create(@Valid @RequestBody CreateApplicationRequest request) {
        return new SecretResponse(manageApplicationUseCase.create(
                new CreateApplicationCommand(request.clientId(), request.workspaceId())));
    }

    @PostMapping("/{clientId}/secret")
    public SecretResponse renewSecret(@PathVariable @Pattern(regexp = APPLICATION_CLIENT_ID) String clientId) {
        return new SecretResponse(manageApplicationUseCase.renewSecret(clientId));
    }

    @DeleteMapping("/{clientId}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void revoke(@PathVariable @Pattern(regexp = APPLICATION_CLIENT_ID) String clientId) {
        manageApplicationUseCase.revoke(clientId);
    }
}
