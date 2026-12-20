package io.github.cassio.ms_auth.adapter.out.persistence;

import io.github.cassio.ms_auth.application.port.out.UserRepository;
import io.github.cassio.ms_auth.domain.user.AuthUser;
import lombok.RequiredArgsConstructor;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;

import java.util.Locale;
import java.util.Optional;

@Service
@RequiredArgsConstructor
public class AuthUserDetailsService implements UserDetailsService {

    private final UserRepository userRepository;

    @Override
    public UserDetails loadUserByUsername(String usernameOrEmail) throws UsernameNotFoundException {
        return find(usernameOrEmail)
            .map(user -> User.withUsername(user.username())
                .password(user.password())
                .disabled(!user.enabled())
                .authorities(user.authorities().toArray(String[]::new))
                .build())
            .orElseThrow(() -> new UsernameNotFoundException("User not found: " + usernameOrEmail));
    }

    private Optional<AuthUser> find(String usernameOrEmail) {
        if (!usernameOrEmail.contains("@")) return userRepository.findByUsername(usernameOrEmail);
        return userRepository.findByEmail(usernameOrEmail)
            .or(() -> userRepository.findByEmail(usernameOrEmail.toLowerCase(Locale.ROOT)))
            .or(() -> userRepository.findByUsername(usernameOrEmail));
    }
}
