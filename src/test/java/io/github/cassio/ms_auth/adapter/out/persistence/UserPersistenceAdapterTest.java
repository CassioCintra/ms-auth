package io.github.cassio.ms_auth.adapter.out.persistence;

import io.github.cassio.ms_auth.TestcontainersConfiguration;
import io.github.cassio.ms_auth.adapter.out.persistence.entity.UserEntity;
import io.github.cassio.ms_auth.domain.user.AuthUser;
import io.github.cassio.ms_auth.domain.user.UserAlreadyExistsException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.transaction.annotation.Transactional;
import org.testcontainers.junit.jupiter.Testcontainers;

import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@Testcontainers(disabledWithoutDocker = true)
@Import(TestcontainersConfiguration.class)
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.NONE)
@Transactional
class UserPersistenceAdapterTest {

    @MockitoBean
    JwtDecoder jwtDecoder;

    @Autowired
    UserPersistenceAdapter sut;

    @Autowired
    UserJpaRepository userJpaRepository;

    @Test
    void shouldReturnUserWhenUsernameExists() {
        userJpaRepository.save(buildEntity("alice_test", "alice_test@example.com", "ROLE_USER"));

        Optional<AuthUser> result = sut.findByUsername("alice_test");

        assertThat(result).isPresent();
        assertThat(result.get().username()).isEqualTo("alice_test");
        assertThat(result.get().email()).isEqualTo("alice_test@example.com");
        assertThat(result.get().authorities()).contains("ROLE_USER");
    }

    @Test
    void shouldReturnEmptyWhenUsernameNotFound() {
        Optional<AuthUser> result = sut.findByUsername("nonexistent_xyz");

        assertThat(result).isEmpty();
    }

    @Test
    void shouldReturnTrueWhenUserExists() {
        userJpaRepository.save(buildEntity("bob_test", "bob_test@example.com", "ROLE_USER"));

        assertThat(sut.existsByUsername("bob_test")).isTrue();
    }

    @Test
    void shouldReturnFalseWhenUserDoesNotExist() {
        assertThat(sut.existsByUsername("nobody_xyz")).isFalse();
    }

    @Test
    void shouldSaveUserWithAuthorities() {
        AuthUser user = new AuthUser(
            null, "carol_test", "hashed", "carol_test@example.com", "Carol Test", true,
            List.of("ROLE_USER", "ROLE_AUTH_ADMIN"));

        var returned = sut.save(user);

        Optional<UserEntity> saved = userJpaRepository.findByUsername("carol_test");
        assertThat(saved).isPresent();
        assertThat(returned.id()).isEqualTo(saved.get().getId());
        assertThat(sut.findById(returned.id())).map(AuthUser::username).contains("carol_test");
        assertThat(saved.get().getAuthorities())
            .containsExactlyInAnyOrder("ROLE_USER", "ROLE_AUTH_ADMIN");
    }

    @ParameterizedTest
    @CsvSource({"dave_test,other@example.com", "other_test,dave_test@example.com"})
    void shouldRefuseTheUserWhenUsernameOrEmailWasTakenMeanwhile(String username, String email) {
        sut.save(user("dave_test", "dave_test@example.com"));

        assertThatThrownBy(() -> sut.save(user(username, email)))
            .isInstanceOf(UserAlreadyExistsException.class);
    }

    @Test
    void shouldNotReportADuplicateWhenTheUsernameIsTooLong() {
        assertThatThrownBy(() -> sut.save(user("x".repeat(51), "long_test@example.com")))
            .isInstanceOf(DataIntegrityViolationException.class);
    }

    private AuthUser user(String username, String email) {
        return new AuthUser(null, username, "hashed", email, "Dave Test", true, List.of("ROLE_USER"));
    }

    private UserEntity buildEntity(String username, String email, String... roles) {
        UserEntity entity = new UserEntity(username, "hashed", email, username);
        entity.setAuthorities(List.of(roles));
        return entity;
    }
}
