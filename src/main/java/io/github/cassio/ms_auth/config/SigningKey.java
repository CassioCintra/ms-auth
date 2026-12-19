package io.github.cassio.ms_auth.config;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.jwk.RSAKey;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.converter.RsaKeyConverters;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateCrtKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.RSAPublicKeySpec;

@Slf4j
final class SigningKey {

    private static final int MINIMUM_SIZE = 2048;

    private SigningKey() {
    }

    static RSAKey load(String file) {
        try {
            return toRsaKey(file.isBlank() ? generateTemporaryKeyPair() : readKeyPair(Path.of(file)));
        } catch (GeneralSecurityException | JOSEException ex) {
            throw new IllegalStateException("Could not prepare the signing key", ex);
        }
    }

    private static KeyPair readKeyPair(Path file) throws GeneralSecurityException {
        var privateKey = readPrivateKey(file);
        if (privateKey.getModulus().bitLength() < MINIMUM_SIZE) {
            throw new IllegalStateException("Signing key in %s is shorter than %d bits".formatted(file, MINIMUM_SIZE));
        }
        var publicKey = KeyFactory.getInstance("RSA")
            .generatePublic(new RSAPublicKeySpec(privateKey.getModulus(), privateKey.getPublicExponent()));
        return new KeyPair(publicKey, privateKey);
    }

    private static RSAPrivateCrtKey readPrivateKey(Path file) {
        try (var content = Files.newInputStream(file)) {
            return (RSAPrivateCrtKey) RsaKeyConverters.pkcs8().convert(content);
        } catch (IOException | RuntimeException ex) {
            throw new IllegalStateException("Could not read a PKCS#8 RSA signing key from " + file, ex);
        }
    }

    private static KeyPair generateTemporaryKeyPair() throws GeneralSecurityException {
        log.warn("AUTH_SIGNING_KEY is not set: using a temporary signing key, tokens will not survive a restart");
        var generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(MINIMUM_SIZE);
        return generator.generateKeyPair();
    }

    private static RSAKey toRsaKey(KeyPair keyPair) throws JOSEException {
        return new RSAKey.Builder((RSAPublicKey) keyPair.getPublic())
            .privateKey(keyPair.getPrivate())
            .keyIDFromThumbprint()
            .build();
    }
}
