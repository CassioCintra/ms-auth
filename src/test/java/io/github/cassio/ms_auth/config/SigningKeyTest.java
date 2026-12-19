package io.github.cassio.ms_auth.config;

import com.nimbusds.jose.JOSEException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@ExtendWith(OutputCaptureExtension.class)
class SigningKeyTest {

    @TempDir
    Path directory;

    @Test
    void shouldLoadTheKeyPairFromTheFile() throws Exception {
        var keyPair = rsaKeyPair(2048);

        var signingKey = SigningKey.load(write(keyPair));

        assertThat(signingKey.toRSAPublicKey()).isEqualTo(keyPair.getPublic());
        assertThat(signingKey.toRSAPrivateKey()).isEqualTo(keyPair.getPrivate());
    }

    @Test
    void shouldKeepTheKeyIdAcrossRestarts() throws Exception {
        var file = write(rsaKeyPair(2048));

        assertThat(SigningKey.load(file).getKeyID()).isEqualTo(SigningKey.load(file).getKeyID());
    }

    @Test
    void shouldChangeTheKeyIdWhenTheKeyChanges() throws Exception {
        var firstId = SigningKey.load(write(rsaKeyPair(2048))).getKeyID();

        assertThat(SigningKey.load(write(rsaKeyPair(2048))).getKeyID()).isNotEqualTo(firstId);
    }

    @Test
    void shouldWarnAndGenerateATemporaryKeyWhenNoFileIsConfigured(CapturedOutput output) throws JOSEException {
        assertThat(SigningKey.load("").toRSAPrivateKey()).isNotNull();
        assertThat(output).contains("AUTH_SIGNING_KEY");
    }

    @Test
    void shouldFailWhenTheFileDoesNotExist() {
        assertThatThrownBy(() -> SigningKey.load(directory.resolve("missing.pem").toString()))
            .isInstanceOf(IllegalStateException.class)
            .hasMessageContaining("missing.pem");
    }

    @Test
    void shouldFailWithoutRevealingTheContentWhenTheFileIsNotAKey() throws IOException {
        var file = Files.writeString(directory.resolve("invalid.pem"), "private-content").toString();

        assertThatThrownBy(() -> SigningKey.load(file))
            .isInstanceOf(IllegalStateException.class)
            .hasMessageContaining("invalid.pem")
            .hasMessageNotContaining("private-content");
    }

    @Test
    void shouldFailWhenTheKeyIsTooShort() throws Exception {
        var file = write(rsaKeyPair(1024));

        assertThatThrownBy(() -> SigningKey.load(file)).isInstanceOf(IllegalStateException.class);
    }

    private static KeyPair rsaKeyPair(int size) throws NoSuchAlgorithmException {
        var generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(size);
        return generator.generateKeyPair();
    }

    private String write(KeyPair keyPair) throws IOException {
        var encoded = Base64.getMimeEncoder().encodeToString(keyPair.getPrivate().getEncoded());
        var pem = "-----BEGIN PRIVATE KEY-----\n" + encoded + "\n-----END PRIVATE KEY-----\n";
        return Files.writeString(directory.resolve("key.pem"), pem).toString();
    }
}
