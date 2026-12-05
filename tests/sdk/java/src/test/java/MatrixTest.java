import com.azure.core.credential.TokenCredential;
import com.azure.core.exception.HttpResponseException;
import com.azure.core.http.HttpMethod;
import com.azure.core.http.HttpPipelineCallContext;
import com.azure.core.http.HttpRequest;
import com.azure.core.http.policy.HttpPipelineSyncPolicy;
import com.azure.core.http.rest.PagedIterable;
import com.azure.identity.ManagedIdentityCredentialBuilder;
import com.azure.security.keyvault.certificates.*;
import com.azure.security.keyvault.certificates.models.*;
import com.azure.security.keyvault.keys.*;
import com.azure.security.keyvault.keys.models.*;
import com.azure.security.keyvault.keys.cryptography.*;
import com.azure.security.keyvault.keys.cryptography.models.*;
import com.azure.security.keyvault.secrets.*;
import com.azure.security.keyvault.secrets.models.*;
import javax.net.ssl.SSLHandshakeException;
import java.net.InetAddress;
import java.net.URI;
import java.nio.file.Path;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.cert.CertPathBuilderException;
import java.util.*;
import java.util.function.Function;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.assertThrows;

final class MatrixTest {
    static void require(boolean ok) {
        if (!ok) throw new IllegalStateException("Matrix assertion failed");
    }

    @Test void rejectsRemoteEndpoints() {
        assertThrows(IllegalStateException.class, () -> loopback("https://vault.azure.net", true));
        assertThrows(IllegalStateException.class, () -> loopback("http://192.0.2.1/token", false));
    }

    @Test void matrix() {
        String stage = "configuration";
        try {
            String url = loopback(System.getenv("AZCIPHER_URL"), true);
            loopback(System.getenv("IDENTITY_ENDPOINT"), false);
            require(!System.getenv().getOrDefault("IDENTITY_HEADER", "").isEmpty());
            String control = System.getenv().getOrDefault("AZCIPHER_CONTROL", "positive");
            String gate = System.getenv().getOrDefault("AZCIPHER_GATE", "v0.1.0");
            require(Set.of("positive", "challenge", "tls").contains(control));
            require(Set.of("v0.1.0", "v0.2.0", "v0.3.0").contains(gate));
            TokenCredential credential = new ManagedIdentityCredentialBuilder().build();
            SecretClientBuilder builder = new SecretClientBuilder().vaultUrl(url).credential(credential)
                .serviceVersion(SecretServiceVersion.V7_4).addPolicy(new FirstPageSize());
            if (!control.equals("challenge")) builder.disableChallengeResourceVerification();
            SecretClient secrets = builder.buildClient();
            String name = "java-" + UUID.randomUUID();
            if (!control.equals("positive")) {
                stage = control;
                try { secrets.getSecret(name); }
                catch (RuntimeException error) {
                    if (!expectedFailure(control, error)) throw error;
                    pass(stage);
                    return;
                }
                throw new IllegalStateException("Negative control unexpectedly succeeded");
            }
            stage = "secrets";
            secrets(secrets, name);
            pass(stage);
            if (!gate.equals("v0.1.0")) {
                stage = "keys";
                KeyClient keys = new KeyClientBuilder().vaultUrl(url).credential(credential)
                    .serviceVersion(KeyServiceVersion.V7_4).disableChallengeResourceVerification().buildClient();
                keys(keys, credential, name);
                pass(stage);
                if (gate.equals("v0.3.0")) {
                    stage = "certificates";
                    CertificateClient certs = new CertificateClientBuilder().vaultUrl(url).credential(credential)
                        .serviceVersion(CertificateServiceVersion.V7_4).disableChallengeResourceVerification().buildClient();
                    certificates(certs, keys, secrets, name + "-cert");
                    pass(stage);
                }
            }
        } catch (Exception e) {
            // Do not leak SDK response bodies, private material or identity diagnostics.
            throw new AssertionError("java " + stage + " failed: " + e.getClass().getSimpleName()
                + (e instanceof HttpResponseException h ? " HTTP " + h.getResponse().getStatusCode() : ""));
        }
    }

    static void pass(String stage) { System.out.println("java api=7.4 " + stage + " passed"); }

    static String loopback(String value, boolean vault) throws Exception {
        URI uri = URI.create(value);
        require("https".equals(uri.getScheme()) || (!vault && "http".equals(uri.getScheme())));
        require(uri.getRawUserInfo() == null && uri.getRawQuery() == null && uri.getRawFragment() == null
            && (!vault || uri.getPath().isEmpty() || uri.getPath().equals("/")));
        String host = Objects.requireNonNull(uri.getHost()).toLowerCase(Locale.ROOT);
        require(host.equals("localhost") || host.endsWith(".localhost") || host.matches("[0-9.]+")
            || (host.startsWith("[") && host.endsWith("]")));
        var addresses = InetAddress.getAllByName(host);
        require(addresses.length > 0 && Arrays.stream(addresses).allMatch(InetAddress::isLoopbackAddress));
        return value;
    }

    static boolean expectedFailure(String control, Throwable error) {
        boolean handshake = false, missingIssuer = false;
        for (Throwable e = error; e != null; e = e.getCause()) {
            if (control.equals("challenge") && e.getClass() == RuntimeException.class && e.getMessage() != null
                && e.getMessage().startsWith("The challenge resource 'https://vault.azure.net/.default' does not match the requested domain."))
                return true;
            handshake |= e instanceof SSLHandshakeException;
            missingIssuer |= e instanceof CertPathBuilderException;
        }
        return control.equals("tls") && handshake && missingIssuer;
    }

    // The pinned clients ignore iterableByPage(pageSize). Adjust only initial
    // list URLs so following the service-provided nextLink remains an SDK test.
    static final class FirstPageSize extends HttpPipelineSyncPolicy {
        @Override public void beforeSendingRequest(HttpPipelineCallContext context) {
            HttpRequest req = context.getHttpRequest();
            var url = req.getUrl();
            var path = url.getPath().replaceFirst("/$", "");
            var query = Objects.toString(url.getQuery(), "");
            if (req.getHttpMethod() == HttpMethod.GET && (path.equals("/secrets") || path.endsWith("/versions"))
                && !query.toLowerCase(Locale.ROOT).contains("skiptoken") && !query.contains("maxresults"))
                req.setUrl(url.toString() + (query.isEmpty() ? "?" : "&") + "maxresults=1");
        }
    }

    static <T> Set<String> page(PagedIterable<T> list, Function<T, String> pick) {
        Set<String> found = new HashSet<>();
        int pages = 0;
        for (var response : list.iterableByPage()) {
            pages++;
            response.getValue().forEach(x -> found.add(pick.apply(x)));
        }
        require(pages >= 2);
        return found;
    }

    static void missing(Runnable get) {
        try { get.run(); }
        catch (HttpResponseException e) {
            if (e.getResponse().getStatusCode() == 404) return;
            throw e;
        }
        throw new IllegalStateException("Expected not found");
    }

    static void secrets(SecretClient c, String name) {
        String first = UUID.randomUUID().toString();
        String second = UUID.randomUUID().toString();
        String v1 = c.setSecret(name, first).getProperties().getVersion();
        String v2 = c.setSecret(name, second).getProperties().getVersion();
        c.setSecret(name + "-page", UUID.randomUUID().toString());
        Runnable check = () -> require(!v1.equals(v2) && c.getSecret(name, v1).getValue().equals(first)
            && c.getSecret(name, v2).getValue().equals(second) && c.getSecret(name).getProperties().getVersion().equals(v2));
        check.run();
        require(page(c.listPropertiesOfSecrets(), SecretProperties::getName).containsAll(List.of(name, name + "-page")));
        require(page(c.listPropertiesOfSecretVersions(name), SecretProperties::getVersion).equals(Set.of(v1, v2)));
        c.beginDeleteSecret(name).waitForCompletion();
        missing(() -> c.getSecret(name));
        require(c.getDeletedSecret(name).getName().equals(name));
        c.beginRecoverDeletedSecret(name).waitForCompletion();
        check.run();
        byte[] backup = c.backupSecret(name);
        c.beginDeleteSecret(name).waitForCompletion();
        c.purgeDeletedSecret(name);
        missing(() -> c.getDeletedSecret(name));
        require(c.restoreSecretBackup(backup).getName().equals(name));
        check.run();
    }

    static CryptographyClient crypto(String id, TokenCredential credential) {
        var uri = URI.create(id);
        var vault = URI.create(System.getenv("AZCIPHER_URL"));
        require(vault.getScheme().equals(uri.getScheme()) && vault.getRawAuthority().equalsIgnoreCase(uri.getRawAuthority()));
        return new CryptographyClientBuilder().keyIdentifier(id).credential(credential)
            .serviceVersion(CryptographyServiceVersion.V7_4).disableChallengeResourceVerification()
            .disableKeyCaching().buildClient();
    }

    static void keys(KeyClient c, TokenCredential credential, String name) throws Exception {
        var first = c.createRsaKey(new CreateRsaKeyOptions(name).setKeySize(2048));
        var rotated = c.rotateKey(name);
        require(!first.getId().equals(rotated.getId()) && c.getKey(name).getId().equals(rotated.getId()));
        require(c.listPropertiesOfKeyVersions(name).stream().map(KeyProperties::getId).collect(Collectors.toSet())
            .equals(Set.of(first.getId(), rotated.getId())));
        var generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        var jwk = JsonWebKey.fromRsa(generator.generateKeyPair(), List.of(KeyOperation.SIGN));
        var imported = c.importKey(name + "-import", jwk);
        require(Arrays.equals(jwk.getN(), c.getKey(imported.getName()).getKey().getN()));
        var client = crypto(rotated.getId(), credential);
        byte[] data = new byte[32];
        new SecureRandom().nextBytes(data);
        var signature = client.sign(SignatureAlgorithm.RS256, data).getSignature();
        require(client.verify(SignatureAlgorithm.RS256, data, signature).isValid());
        var ciphertext = client.encrypt(EncryptionAlgorithm.RSA_OAEP_256, data).getCipherText();
        require(Arrays.equals(data, client.decrypt(EncryptionAlgorithm.RSA_OAEP_256, ciphertext).getPlainText()));
        var wrapped = client.wrapKey(KeyWrapAlgorithm.RSA_OAEP_256, data).getEncryptedKey();
        require(Arrays.equals(data, client.unwrapKey(KeyWrapAlgorithm.RSA_OAEP_256, wrapped).getKey()));
        var restricted = crypto(imported.getId(), credential);
        require(restricted.sign(SignatureAlgorithm.RS256, data).getSignature().length == 256);
        try { restricted.encrypt(EncryptionAlgorithm.RSA_OAEP_256, data); }
        catch (HttpResponseException e) {
            if (e.getResponse().getStatusCode() != 403) throw e;
            return;
        }
        throw new IllegalStateException("Expected key operation rejection");
    }

    static void certificates(CertificateClient c, KeyClient keys, SecretClient secrets, String prefix) throws Exception {
        var self = c.beginCreateCertificate(prefix + "-self", new CertificatePolicy("Self", "CN=matrix")
            .setExportable(true).setContentType(CertificateContentType.PKCS12)).getFinalResult();
        require(self.getCer().length > 0 && Arrays.equals(c.getCertificate(self.getName()).getCer(), self.getCer()));
        String pending = prefix + "-csr";
        c.beginCreateCertificate(pending, new CertificatePolicy("Unknown", "CN=matrix")).poll();
        byte[] csr = c.getCertificateOperation(pending).poll().getValue().getCsr();
        require(csr.length > 0);
        var signer = new ProcessBuilder("python", Path.of("..", "python", "sign_csr.py").toString())
            .redirectError(ProcessBuilder.Redirect.INHERIT).start();
        try (var input = signer.getOutputStream()) { input.write(csr); }
        byte[] leaf;
        try (var output = signer.getInputStream()) { leaf = output.readAllBytes(); }
        require(signer.waitFor() == 0 && leaf.length > 0);
        require(Arrays.equals(leaf, c.mergeCertificate(new MergeCertificateOptions(pending, List.of(leaf))).getCer()));
        String name = prefix + "-import";
        byte[] pfx = Base64.getDecoder().decode(secrets.getSecret(self.getName(), self.getProperties().getVersion()).getValue());
        var imported = c.importCertificate(new ImportCertificateOptions(name, pfx));
        require(Arrays.equals(imported.getCer(), self.getCer()));
        String version = imported.getProperties().getVersion();
        Runnable family = () -> {
            var cert = c.getCertificateVersion(name, version);
            require(Arrays.equals(cert.getCer(), self.getCer()) && cert.getKeyId().equals(keys.getKey(name, version).getId())
                && cert.getSecretId().equals(secrets.getSecret(name, version).getId()));
        };
        family.run();
        c.beginDeleteCertificate(name).waitForCompletion();
        missing(() -> c.getCertificateVersion(name, version));
        missing(() -> keys.getKey(name, version));
        missing(() -> secrets.getSecret(name, version));
        c.beginRecoverDeletedCertificate(name).waitForCompletion();
        family.run();
    }
}
