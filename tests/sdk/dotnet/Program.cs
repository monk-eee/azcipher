using System.Diagnostics;
using System.Net;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Azure;
using Azure.Core;
using Azure.Core.Pipeline;
using Azure.Identity;
using Azure.Security.KeyVault.Certificates;
using Azure.Security.KeyVault.Keys;
using Azure.Security.KeyVault.Keys.Cryptography;
using Azure.Security.KeyVault.Secrets;

internal static class Matrix
{
    static async Task<int> Main()
    {
        string stage = "configuration";
        try
        {
            var vault = await LoopbackAsync(Environment.GetEnvironmentVariable("AZCIPHER_URL"), vault: true);
            await LoopbackAsync(Environment.GetEnvironmentVariable("IDENTITY_ENDPOINT"), vault: false);
            Require(!string.IsNullOrEmpty(Environment.GetEnvironmentVariable("IDENTITY_HEADER")));
            var gate = Environment.GetEnvironmentVariable("AZCIPHER_GATE") ?? "v0.1.0";
            var control = Environment.GetEnvironmentVariable("AZCIPHER_CONTROL") ?? "positive";
            Require(gate is "v0.1.0" or "v0.2.0" or "v0.3.0");
            Require(control is "positive" or "challenge" or "tls");
            var credential = new ManagedIdentityCredential(ManagedIdentityId.SystemAssigned);
            var transport = VaultTransport();
            var options = new SecretClientOptions(SecretClientOptions.ServiceVersion.V7_4)
                { DisableChallengeResourceVerification = control != "challenge" };
            if (transport is not null) options.Transport = transport;
            options.Retry.MaxRetries = 0;
            options.AddPolicy(new FirstPageSize(), HttpPipelinePosition.PerCall);
            var secrets = new SecretClient(vault, credential, options);
            string name = $"dotnet-{Guid.NewGuid():N}";
            if (control != "positive")
            {
                stage = control;
                try
                {
                    await secrets.GetSecretAsync(name);
                    throw new InvalidOperationException("Negative control unexpectedly succeeded");
                }
                catch (InvalidOperationException e) when (control == "challenge" &&
                    e.Message.Contains("The challenge resource 'vault.azure.net' does not match the requested domain."))
                { }
                catch (Exception e) when (control == "tls" && IsUntrustedChain(e)) { }
                await PassAsync(stage);
                return 0;
            }
            stage = "secrets";
            await SecretsAsync(secrets, name);
            await PassAsync(stage);
            if (gate != "v0.1.0")
            {
                stage = "keys";
                var keyOptions = new KeyClientOptions(KeyClientOptions.ServiceVersion.V7_4)
                    { DisableChallengeResourceVerification = true };
                if (transport is not null) keyOptions.Transport = transport;
                var keys = new KeyClient(vault, credential, keyOptions);
                await KeysAsync(keys, credential, name, transport);
                await PassAsync(stage);
                if (gate == "v0.3.0")
                {
                    stage = "certificates";
                    var certOptions = new CertificateClientOptions(CertificateClientOptions.ServiceVersion.V7_4)
                        { DisableChallengeResourceVerification = true };
                    if (transport is not null) certOptions.Transport = transport;
                    var certs = new CertificateClient(vault, credential, certOptions);
                    await CertificatesAsync(certs, keys, secrets, name + "-cert");
                    await PassAsync(stage);
                }
            }
            return 0;
        }
        catch (Exception e)
        {
            // SDK exception messages can contain response bodies and credential diagnostics.
            await Console.Error.WriteLineAsync($"dotnet {stage} failed: {e.GetType().Name}" +
                (e is RequestFailedException r ? $" HTTP {r.Status}" : ""));
            return 1;
        }
    }

    static Task PassAsync(string stage) => Console.Out.WriteLineAsync($"dotnet api=7.4 {stage} passed");
    static void Require(bool ok) { if (!ok) throw new InvalidOperationException("Matrix assertion failed"); }

    static async Task<Uri> LoopbackAsync(string? value, bool vault)
    {
        var uri = new Uri(value!, UriKind.Absolute);
        Require(uri.Scheme == "https" || (!vault && uri.Scheme == "http"));
        Require(uri.UserInfo == "" && uri.Fragment == "" && uri.Query == "" && (!vault || uri.AbsolutePath == "/"));
        string host = uri.IdnHost;
        if (IPAddress.TryParse(host, out var ip)) Require(IPAddress.IsLoopback(ip));
        else
        {
            Require(host == "localhost" || host.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase));
            var addresses = await Dns.GetHostAddressesAsync(host);
            Require(addresses.Length > 0 && addresses.All(IPAddress.IsLoopback));
        }
        return uri;
    }

    // Windows has no portable CA variable. With SSL_CERT_FILE set, vault TLS trusts only
    // those PEM roots (as the Go suite does); chain and host-name validation still apply.
    static HttpClientTransport? VaultTransport()
    {
        string? file = Environment.GetEnvironmentVariable("SSL_CERT_FILE");
        if (string.IsNullOrEmpty(file)) return null;
        var roots = new X509Certificate2Collection();
        roots.ImportFromPemFile(file);
        Require(roots.Count > 0);
        var policy = new X509ChainPolicy
            { TrustMode = X509ChainTrustMode.CustomRootTrust, RevocationMode = X509RevocationMode.NoCheck };
        policy.CustomTrustStore.AddRange(roots);
        var handler = new SocketsHttpHandler();
        handler.SslOptions.CertificateChainPolicy = policy;
        return new HttpClientTransport(new HttpClient(handler));
    }

    static bool IsUntrustedChain(Exception e) =>
        (e is AuthenticationException && (e.Message.Contains("UntrustedRoot") || e.Message.Contains("PartialChain")))
        || (e is AggregateException aggregate && aggregate.InnerExceptions.Any(IsUntrustedChain))
        || (e.InnerException is { } inner && IsUntrustedChain(inner));

    // The pinned SDK ignores AsPages(pageSizeHint). Set the service's initial maxresults
    // and leave opaque continuation URLs untouched.
    sealed class FirstPageSize : HttpPipelineSynchronousPolicy
    {
        public override void OnSendingRequest(HttpMessage message)
        {
            var uri = message.Request.Uri;
            if (message.Request.Method == RequestMethod.Get &&
                (uri.Path.TrimEnd('/') == "/secrets" || uri.Path.TrimEnd('/').EndsWith("/versions")) &&
                !uri.Query.Contains("skiptoken", StringComparison.OrdinalIgnoreCase) &&
                !uri.Query.Contains("maxresults", StringComparison.OrdinalIgnoreCase))
                uri.AppendQuery("maxresults", "1");
        }
    }

    static async Task SecretsAsync(SecretClient c, string name)
    {
        static string NewValue() => Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
        var first = NewValue();
        var second = NewValue();
        string v1 = (await c.SetSecretAsync(name, first)).Value.Properties.Version;
        string v2 = (await c.SetSecretAsync(name, second)).Value.Properties.Version;
        await c.SetSecretAsync(name + "-page", NewValue());
        async Task CheckVersionsAsync()
        {
            Require(v1 != v2 && (await c.GetSecretAsync(name, v1)).Value.Value == first &&
                (await c.GetSecretAsync(name, v2)).Value.Value == second &&
                (await c.GetSecretAsync(name)).Value.Properties.Version == v2);
        }
        static async Task<HashSet<string>> PageAsync(AsyncPageable<SecretProperties> properties,
            Func<SecretProperties, string> select)
        {
            var found = new HashSet<string>();
            int count = 0;
            await foreach (var page in properties.AsPages())
            {
                count++;
                found.UnionWith(page.Values.Select(select));
            }
            Require(count >= 2);
            return found;
        }
        await CheckVersionsAsync();
        var names = await PageAsync(c.GetPropertiesOfSecretsAsync(), p => p.Name);
        var versions = await PageAsync(c.GetPropertiesOfSecretVersionsAsync(name), p => p.Version);
        Require(names.IsSupersetOf([name, name + "-page"]) && versions.SetEquals([v1, v2]));
        await (await c.StartDeleteSecretAsync(name)).WaitForCompletionAsync();
        await MissingAsync(() => c.GetSecretAsync(name));
        Require((await c.GetDeletedSecretAsync(name)).Value.Name == name);
        await (await c.StartRecoverDeletedSecretAsync(name)).WaitForCompletionAsync();
        await CheckVersionsAsync();
        var backup = (await c.BackupSecretAsync(name)).Value;
        await (await c.StartDeleteSecretAsync(name)).WaitForCompletionAsync();
        await c.PurgeDeletedSecretAsync(name);
        await MissingAsync(() => c.GetDeletedSecretAsync(name));
        Require((await c.RestoreSecretBackupAsync(backup)).Value.Name == name);
        await CheckVersionsAsync();
    }

    static async Task MissingAsync(Func<Task> get)
    {
        try { await get(); }
        catch (RequestFailedException e) when (e.Status == 404) { return; }
        throw new InvalidOperationException("Expected not found");
    }

    // CryptographyClient has no public remote-only switch in this SDK. Refuse its
    // optional key download so it takes its supported no-read-access remote path.
    // Only GET is blocked; each operation under test must receive a real POST response.
    sealed class NoPublicKeyDownload : HttpPipelineSynchronousPolicy
    {
        public override void OnSendingRequest(HttpMessage message)
        {
            if (message.Request.Method == RequestMethod.Get)
                throw new RequestFailedException(403, "Public key download disabled by the test client");
        }
    }

    static async Task KeysAsync(KeyClient keys, TokenCredential credential, string name, HttpClientTransport? transport)
    {
        var created = (await keys.CreateRsaKeyAsync(new CreateRsaKeyOptions(name) { KeySize = 2048 })).Value;
        var rotated = (await keys.RotateKeyAsync(name)).Value;
        Require(created.Id != rotated.Id && (await keys.GetKeyAsync(name)).Value.Id == rotated.Id);
        var ids = new HashSet<Uri>();
        await foreach (var properties in keys.GetPropertiesOfKeyVersionsAsync(name)) ids.Add(properties.Id);
        Require(ids.SetEquals([created.Id, rotated.Id]));
        using var rsa = RSA.Create(2048);
        var imported = (await keys.ImportKeyAsync(name + "-import", new JsonWebKey(rsa, includePrivateParameters: true,
            keyOps: [KeyOperation.Sign]))).Value;
        Require((await keys.GetKeyAsync(imported.Name)).Value.Key.N.SequenceEqual(rsa.ExportParameters(false).Modulus!));
        var options = new CryptographyClientOptions(CryptographyClientOptions.ServiceVersion.V7_4)
            { DisableChallengeResourceVerification = true };
        if (transport is not null) options.Transport = transport;
        options.AddPolicy(new NoPublicKeyDownload(), HttpPipelinePosition.PerCall);
        CryptographyClient Remote(Uri id)
        {
            Require(id.GetLeftPart(UriPartial.Authority) == keys.VaultUri.GetLeftPart(UriPartial.Authority));
            return new CryptographyClient(id, credential, options);
        }
        var crypto = Remote(rotated.Id);
        byte[] value = RandomNumberGenerator.GetBytes(32);
        var signature = (await crypto.SignAsync(SignatureAlgorithm.RS256, value)).Signature;
        Require((await crypto.VerifyAsync(SignatureAlgorithm.RS256, value, signature)).IsValid);
        var ciphertext = (await crypto.EncryptAsync(EncryptionAlgorithm.RsaOaep256, value)).Ciphertext;
        Require((await crypto.DecryptAsync(EncryptionAlgorithm.RsaOaep256, ciphertext)).Plaintext.SequenceEqual(value));
        var wrapped = (await crypto.WrapKeyAsync(KeyWrapAlgorithm.RsaOaep256, value)).EncryptedKey;
        Require((await crypto.UnwrapKeyAsync(KeyWrapAlgorithm.RsaOaep256, wrapped)).Key.SequenceEqual(value));
        try { await Remote(imported.Id).EncryptAsync(EncryptionAlgorithm.RsaOaep256, value); }
        catch (RequestFailedException e) when (e.Status == 403 && e.GetRawResponse() is { } response)
        {
            using var body = JsonDocument.Parse(response.Content);
            Require(body.RootElement.GetProperty("error").GetProperty("innererror").GetProperty("code").GetString()
                == "KeyOperationForbidden");
            return;
        }
        throw new InvalidOperationException("Expected key operation rejection");
    }

    static async Task CertificatesAsync(CertificateClient certs, KeyClient keys, SecretClient secrets, string prefix)
    {
        var issuance = await certs.StartCreateCertificateAsync(prefix + "-self", new CertificatePolicy("Self", "CN=matrix")
            { Exportable = true, ContentType = CertificateContentType.Pkcs12 });
        var self = (await issuance.WaitForCompletionAsync()).Value;
        Require(self.Cer.Length > 0 && (await certs.GetCertificateAsync(self.Name)).Value.Cer.SequenceEqual(self.Cer));
        string pending = prefix + "-csr";
        await certs.StartCreateCertificateAsync(pending, new CertificatePolicy("Unknown", "CN=matrix"));
        byte[] csr = (await certs.GetCertificateOperationAsync(pending)).Properties.Csr;
        Require(csr.Length > 0);
        var leaf = await SignCsrAsync(csr);
        Require((await certs.MergeCertificateAsync(new MergeCertificateOptions(pending, [leaf]))).Value.Cer.SequenceEqual(leaf));
        string name = prefix + "-import";
        var pfx = Convert.FromBase64String((await secrets.GetSecretAsync(self.Name, self.Properties.Version)).Value.Value);
        var imported = (await certs.ImportCertificateAsync(new ImportCertificateOptions(name, pfx))).Value;
        Require(imported.Cer.SequenceEqual(self.Cer));
        string version = imported.Properties.Version;
        async Task FamilyAsync()
        {
            var cert = (await certs.GetCertificateVersionAsync(name, version)).Value;
            Require(cert.Cer.SequenceEqual(self.Cer) && cert.KeyId == (await keys.GetKeyAsync(name, version)).Value.Id &&
                cert.SecretId == (await secrets.GetSecretAsync(name, version)).Value.Id);
        }
        await FamilyAsync();
        await (await certs.StartDeleteCertificateAsync(name)).WaitForCompletionAsync();
        await MissingAsync(() => certs.GetCertificateVersionAsync(name, version));
        await MissingAsync(() => keys.GetKeyAsync(name, version));
        await MissingAsync(() => secrets.GetSecretAsync(name, version));
        await (await certs.StartRecoverDeletedCertificateAsync(name)).WaitForCompletionAsync();
        await FamilyAsync();
    }

    static async Task<byte[]> SignCsrAsync(byte[] csr)
    {
        var start = new ProcessStartInfo("python") { RedirectStandardInput = true, RedirectStandardOutput = true };
        start.ArgumentList.Add(Path.Combine("..", "python", "sign_csr.py"));
        using var child = Process.Start(start)!;
        await using (var input = child.StandardInput.BaseStream) await input.WriteAsync(csr);
        using var output = new MemoryStream();
        await child.StandardOutput.BaseStream.CopyToAsync(output);
        await child.WaitForExitAsync();
        Require(child.ExitCode == 0 && output.Length > 0);
        return output.ToArray();
    }
}
