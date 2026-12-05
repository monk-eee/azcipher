import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash, generateKeyPairSync, randomBytes, randomUUID, X509Certificate } from "node:crypto";
import { lookup } from "node:dns/promises";
import { isIP } from "node:net";
import { fileURLToPath } from "node:url";
import { ManagedIdentityCredential } from "@azure/identity";
import { CertificateClient } from "@azure/keyvault-certificates";
import { KeyClient, CryptographyClient } from "@azure/keyvault-keys";
import { SecretClient } from "@azure/keyvault-secrets";

const api = "7.4";
const gate = process.env.AZCIPHER_GATE ?? "v0.1.0";
const control = process.env.AZCIPHER_CONTROL ?? "positive";
const vault = process.env.AZCIPHER_URL;
const prefix = `js-${randomUUID()}`;
const options = {
  serviceVersion: api,
  retryOptions: { maxRetries: 0 },
  ...(control === "challenge" ? {} : { disableChallengeResourceVerification: true }),
};

async function checkLoopback(raw, protocols) {
  const uri = new URL(raw);
  assert.ok(protocols.includes(uri.protocol) && !uri.username && !uri.password && !uri.search && !uri.hash);
  const host = uri.hostname.replace(/^\[|\]$/g, "");
  const local = (ip) => ip === "::1" || (isIP(ip) === 4 && ip.startsWith("127."));
  if (local(host)) return;
  assert.ok(host === "localhost" || host.endsWith(".localhost"));
  const addresses = await lookup(host, { all: true });
  assert.ok(addresses.length && addresses.every(({ address }) => local(address)));
}

async function pages(iterator) {
  const items = [];
  for await (const page of iterator.byPage({ maxPageSize: 1 })) {
    assert.ok(page.length <= 1);
    items.push(...page);
  }
  return items;
}

async function done(poller) {
  return (await poller).pollUntilDone({ abortSignal: AbortSignal.timeout(60_000) });
}

function missing(request, code) {
  return assert.rejects(request, (e) => e.statusCode === 404 && e.details?.error?.code === code);
}

async function secrets(client) {
  const name = `${prefix}-s`;
  const other = `${name}-other`;
  const values = [randomUUID(), randomUUID()];
  const versions = [];
  for (const value of values) {
    const written = await client.setSecret(name, value);
    assert.ok(written.properties.version);
    versions.push(written.properties.version);
  }
  assert.notEqual(versions[0], versions[1]);
  const verifyVersions = async () => {
    for (const [i, version] of versions.entries()) {
      const read = await client.getSecret(name, { version });
      assert.equal(read.properties.version, version);
      assert.ok(read.value === values[i]);
    }
    assert.ok((await client.getSecret(name)).value === values[1]);
  };
  await verifyVersions();
  await client.setSecret(other, randomUUID());
  const names = (await pages(client.listPropertiesOfSecrets())).map((p) => p.name);
  assert.ok(names.includes(name) && names.includes(other));
  assert.deepEqual((await pages(client.listPropertiesOfSecretVersions(name))).map((p) => p.version).sort(), [...versions].sort());
  await done(client.beginDeleteSecret(name));
  await missing(client.getSecret(name), "SecretNotFound");
  assert.equal((await client.getDeletedSecret(name)).name, name);
  await done(client.beginRecoverDeletedSecret(name));
  await verifyVersions();
  const backup = await client.backupSecret(name);
  assert.ok(backup?.length);
  await done(client.beginDeleteSecret(name));
  await client.purgeDeletedSecret(name);
  await missing(client.getDeletedSecret(name), "SecretNotFound");
  await client.restoreSecretBackup(backup);
  await verifyVersions();
}

function remoteCrypto({ id, name, properties }, credential) {
  assert.equal(new URL(id).origin, new URL(vault).origin);
  // An ID string alone makes this SDK fetch the public JWK for local operations.
  // A KeyVaultKey descriptor without JWK or keyOperations delegates both crypto
  // and permission checks to the vault, including verify, encrypt and wrap.
  return new CryptographyClient({ id, name, properties }, credential, options);
}

async function keys(client, credential) {
  const name = `${prefix}-k`;
  const key = await client.createKey(name, "RSA", { keySize: 2048 });
  const version = key.properties.version;
  assert.ok(version);
  assert.equal((await client.getKey(name, { version })).id, key.id);
  const rotated = await client.rotateKey(name);
  assert.ok(rotated.properties.version && rotated.properties.version !== version);
  assert.equal((await client.getKey(name)).id, rotated.id);
  const ids = (await pages(client.listPropertiesOfKeyVersions(name))).map((p) => p.id);
  assert.deepEqual(ids.sort(), [key.id, rotated.id].sort());

  const crypto = remoteCrypto(rotated, credential);
  const plaintext = randomBytes(32);
  const digest = createHash("sha256").update(plaintext).digest();
  const sig = await crypto.sign("RS256", digest);
  assert.ok((await crypto.verify("RS256", digest, sig.result)).result);
  const differentDigest = Buffer.from(digest);
  differentDigest[0] ^= 1;
  assert.equal((await crypto.verify("RS256", differentDigest, sig.result)).result, false);
  const encrypted = await crypto.encrypt("RSA-OAEP-256", plaintext);
  const decrypted = await crypto.decrypt("RSA-OAEP-256", encrypted.result);
  assert.ok(plaintext.equals(decrypted.result));
  const wrapped = await crypto.wrapKey("RSA-OAEP-256", plaintext);
  const unwrapped = await crypto.unwrapKey("RSA-OAEP-256", wrapped.result);
  assert.ok(plaintext.equals(unwrapped.result));

  const jwk = generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey.export({ format: "jwk" });
  const material = { kty: "RSA", keyOps: ["encrypt", "decrypt"] };
  for (const field of ["n", "e", "d", "p", "q", "dp", "dq", "qi"]) {
    material[field] = Buffer.from(jwk[field], "base64url");
  }
  const imported = await client.importKey(`${name}-import`, material);
  const fetched = await client.getKey(imported.name, { version: imported.properties.version });
  assert.ok(material.n.equals(fetched.key.n));
  const limited = remoteCrypto(fetched, credential);
  const sealed = await limited.encrypt("RSA-OAEP-256", plaintext);
  assert.ok(plaintext.equals((await limited.decrypt("RSA-OAEP-256", sealed.result)).result));
  await assert.rejects(limited.sign("RS256", digest), (e) =>
    e.statusCode === 403 && e.details?.error?.code === "Forbidden" &&
    e.details.error.innerError?.code === "KeyOperationForbidden");
}

async function certificates(client, keyClient, secretClient) {
  const name = `${prefix}-c`;
  const policy = { issuerName: "Self", subject: `CN=${name}`, exportable: true, contentType: "application/x-pkcs12" };
  const family = async (cert) => {
    const version = cert.properties.version;
    assert.ok(version && cert.keyId && cert.secretId);
    const read = await client.getCertificateVersion(cert.name, version);
    assert.equal(read.properties.id, cert.properties.id);
    assert.ok(Buffer.from(read.cer).equals(cert.cer));
    assert.equal((await keyClient.getKey(cert.name, { version })).id, cert.keyId);
    const secret = await secretClient.getSecret(cert.name, { version });
    assert.equal(secret.properties.id, cert.secretId);
    assert.ok(secret.value?.length);
    return secret;
  };
  const issued = await done(client.beginCreateCertificate(name, policy));
  const self = new X509Certificate(issued.cer);
  assert.ok(self.checkIssued(self) && self.verify(self.publicKey));
  const pfx = await family(issued);
  const imported = await client.importCertificate(`${name}-import`, Buffer.from(pfx.value, "base64"));
  assert.ok(self.raw.equals(imported.cer));
  await family(imported);

  const pendingName = `${name}-pending`;
  await client.beginCreateCertificate(pendingName, { ...policy, issuerName: "Unknown" });
  // The create poller's public state omits the operation in this SDK; the operation poller has it.
  const operation = await client.getCertificateOperation(pendingName);
  const { csr, status } = operation.getOperationState().certificateOperation;
  assert.equal(status, "inProgress");
  assert.ok(csr?.length);
  const helper = fileURLToPath(new URL("../python/sign_csr.py", import.meta.url));
  const signed = spawnSync("python", [helper], { input: csr, timeout: 30_000 });
  assert.ok(signed.status === 0 && signed.stdout?.length, "CSR signing failed");
  const merged = await client.mergeCertificate(pendingName, [signed.stdout]);
  assert.ok(signed.stdout.equals(merged.cer));
  await family(merged);

  await done(client.beginDeleteCertificate(imported.name));
  await missing(client.getCertificate(imported.name), "CertificateNotFound");
  await missing(keyClient.getKey(imported.name), "KeyNotFound");
  await missing(secretClient.getSecret(imported.name), "SecretNotFound");
  await done(client.beginRecoverDeletedCertificate(imported.name));
  await family(imported);
}

let stage = "configuration";
async function main() {
  assert.ok(["v0.1.0", "v0.2.0", "v0.3.0"].includes(gate));
  assert.ok(["positive", "challenge", "tls"].includes(control));
  assert.ok(vault && process.env.IDENTITY_ENDPOINT && process.env.IDENTITY_HEADER);
  assert.notEqual(process.env.NODE_TLS_REJECT_UNAUTHORIZED, "0");
  await checkLoopback(vault, ["https:"]);
  assert.equal(new URL(vault).pathname, "/");
  await checkLoopback(process.env.IDENTITY_ENDPOINT, ["http:", "https:"]);
  const credential = new ManagedIdentityCredential();
  const secretClient = new SecretClient(vault, credential, options);
  if (control !== "positive") {
    stage = control;
    const untrusted = new Set(["DEPTH_ZERO_SELF_SIGNED_CERT", "SELF_SIGNED_CERT_IN_CHAIN",
      "UNABLE_TO_GET_ISSUER_CERT_LOCALLY", "UNABLE_TO_VERIFY_LEAF_SIGNATURE"]);
    await assert.rejects(secretClient.getSecret(`${prefix}-probe`), (e) => control === "tls"
      ? untrusted.has(e.code)
      : e.message.startsWith("The challenge resource 'vault.azure.net' does not match the requested domain."));
    console.log(`js api=${api} ${control} passed`);
    return;
  }
  stage = "secrets";
  await secrets(secretClient);
  console.log(`js api=${api} secrets passed`);
  if (gate === "v0.1.0") return;
  stage = "keys";
  const keyClient = new KeyClient(vault, credential, options);
  await keys(keyClient, credential);
  console.log(`js api=${api} keys passed`);
  if (gate === "v0.2.0") return;
  stage = "certificates";
  await certificates(new CertificateClient(vault, credential, options), keyClient, secretClient);
  console.log(`js api=${api} certificates passed`);
}

main().catch(() => {
  // SDK exception messages and assertion diffs may contain vault material.
  console.error(`js api=${api} ${stage} failed`);
  process.exitCode = 1;
});
