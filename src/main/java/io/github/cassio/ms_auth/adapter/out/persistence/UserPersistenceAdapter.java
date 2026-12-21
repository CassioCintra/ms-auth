package io.github.cassio.ms_auth.adapter.out.persistence;

import io.github.cassio.ms_auth.adapter.out.persistence.entity.UserEntity;
import io.github.cassio.ms_auth.domain.user.AuthUser;
import io.github.cassio.ms_auth.application.port.out.UserRepository;
import io.github.cassio.ms_auth.domain.user.UserAlreadyExistsException;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.hibernate.exception.ConstraintViolationException;
import org.hibernate.exception.ConstraintViolationException.ConstraintKind;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import java.util.Optional;
import java.util.UUID;

@Slf4j
@Component
@RequiredArgsConstructor
public class UserPersistenceAdapter implements UserRepository {

    private final UserJpaRepository userJpaRepository;

    @Override
    public Optional<AuthUser> findById(UUID id) {
        return userJpaRepository.findById(id).map(UserEntity::toDomain);
    }

    @Override
    public Optional<AuthUser> findByUsername(String username) {
        return userJpaRepository.findByUsername(username).map(UserEntity::toDomain);
    }

    @Override
    public Optional<AuthUser> findByEmail(String email) {
        return userJpaRepository.findByEmail(email).map(UserEntity::toDomain);
    }

    @Override
    public boolean existsByUsername(String username) {
        return userJpaRepository.existsByUsername(username);
    }

    @Override
    public AuthUser save(AuthUser user) {
        try {
            var saved = userJpaRepository.saveAndFlush(UserEntity.from(user)).toDomain();
            log.debug("User persisted [userId={}, roles={}]", saved.id(), saved.authorities());
            return saved;
        } catch (DataIntegrityViolationException ex) {
            if (!isDuplicate(ex)) throw ex;
            log.warn("User already persisted by another request");
            throw UserAlreadyExistsException.usernameOrEmailInUse();
        }
    }

    @Override
    @Transactional
    public void update(AuthUser user) {
        var entity = userJpaRepository.findByUsername(user.username())
            .orElseThrow(() -> new IllegalStateException("User not found: " + user.username()));
        entity.setPassword(user.password());
        entity.setEmail(user.email());
        entity.setFullName(user.fullName());
        entity.setEnabled(user.enabled());
        entity.getAuthorities().clear();
        entity.getAuthorities().addAll(user.authorities());
        userJpaRepository.save(entity);
        log.debug("User updated [userId={}, roles={}]", entity.getId(), user.authorities());
    }

    private static boolean isDuplicate(DataIntegrityViolationException ex) {
        return ex.getCause() instanceof ConstraintViolationException violation
                && violation.getKind() == ConstraintKind.UNIQUE;
    }
}
