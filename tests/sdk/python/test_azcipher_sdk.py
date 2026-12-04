import base64
import hashlib
import os
import secrets
import unittest
from uuid import uuid4
from urllib.parse import urlsplit

from azure.core.exceptions import AzureError, HttpResponseError, ResourceNotFoundError, ServiceRequestError
from azure.core.rest import HttpRequest
from azure.identity import ManagedIdentityCredential
from azure.keyvault.certificates import CertificateClient, CertificatePolicy
from azure.keyvault.keys import JsonWebKey, KeyClient
from azure.keyvault.keys.crypto import CryptographyClient, EncryptionAlgorithm, KeyWrapAlgorithm, SignatureAlgorithm
from azure.keyvault.secrets import SecretClient
from cryptography.hazmat.primitives.asymmetric import rsa

from run_matrix import GATES, endpoint
from sign_csr import sign


VERSION = "7.5"


def name():
    return "python-" + uuid4().hex


def jwk():
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048).private_numbers()
    public = private.public_numbers
    fields = dict(n=public.n, e=public.e, p=private.p, q=private.q, d=private.d,
                  dp=private.dmp1, dq=private.dmq1, qi=private.iqmp)
    return JsonWebKey(kty="RSA", key_ops=["sign", "verify", "encrypt", "decrypt", "wrapKey", "unwrapKey"],
                      **{k: v.to_bytes((v.bit_length() + 7) // 8, "big") for k, v in fields.items()})


class VaultMatrix(unittest.TestCase):
    def test_selected_gate(self):
        try:
            self.run_gate()
        except AzureError as error:
            # SDK exception text can include the server's response body.
            raise AssertionError(f"{type(error).__name__} (status={getattr(error, 'status_code', None)})") from None

    def run_gate(self):
        url = os.environ["AZCIPHER_URL"]
        endpoint(url, {"https"})
        endpoint(os.environ["IDENTITY_ENDPOINT"], {"http", "https"})
        mode = os.environ["AZCIPHER_CONTROL"]
        gate = GATES.index(os.environ.get("AZCIPHER_GATE", GATES[0]))
        self.credential = ManagedIdentityCredential()
        self.addCleanup(self.credential.close)
        if mode == "challenge":
            with SecretClient(url, self.credential, api_version=VERSION) as client:
                with self.assertRaisesRegex(ValueError, "challenge resource .* does not match"):
                    client.get_secret(name())
            return
        self.options = dict(api_version=VERSION, verify_challenge_resource=False, retry_total=0)
        with SecretClient(url, self.credential, **self.options) as client:
            if mode == "tls":
                with self.assertRaisesRegex(ServiceRequestError, "CERTIFICATE_VERIFY_FAILED.*(?:issuer|self.signed)"):
                    client.get_secret(name())
                return
            self.assertEqual(mode, "positive")
            self.secret_lifecycle(client)
            if gate >= 1:
                with KeyClient(url, self.credential, **self.options) as keys:
                    self.key_lifecycle(keys)
                    if gate >= 2:
                        with CertificateClient(url, self.credential, **self.options) as certs:
                            self.certificate_lifecycle(certs, keys, client)

    def secret_lifecycle(self, client):
        n = name()
        values = [secrets.token_hex(16) for _ in range(2)]
        versions = [client.set_secret(n, value).properties.version for value in values]
        self.assertNotEqual(*versions)
        second = name()
        client.set_secret(second, secrets.token_hex(16))
        def paged(properties):
            pages = [list(page) for page in properties.by_page()]
            self.assertGreaterEqual(len(pages), 2)
            self.assertTrue(all(len(page) == 1 for page in pages))
            return [page[0] for page in pages]

        names = {p.name for p in paged(client.list_properties_of_secrets(max_page_size=1))}
        self.assertTrue({n, second} <= names)
        self.assertEqual({p.version for p in paged(client.list_properties_of_secret_versions(n, max_page_size=1))},
                         set(versions))

        def verify_versions():
            for v, value in zip(versions, values):
                self.assertTrue(client.get_secret(n, v).value == value, "Versioned value mismatch")

        verify_versions()
        client.begin_delete_secret(n).result()
        with self.assertRaises(ResourceNotFoundError):
            client.get_secret(n)
        client.begin_recover_deleted_secret(n).result()
        verify_versions()
        backup = client.backup_secret(n)
        client.begin_delete_secret(n).result()
        client.purge_deleted_secret(n)
        with self.assertRaises(ResourceNotFoundError):
            client.get_deleted_secret(n)
        client.restore_secret_backup(backup)
        verify_versions()

    def key_lifecycle(self, keys):
        n = name()
        key = keys.create_rsa_key(n, size=2048)
        self.assertEqual(keys.get_key(n).id, key.id)
        rotated = keys.rotate_key(n)
        self.assertNotEqual(rotated.id, key.id)
        self.assertEqual({p.version for p in keys.list_properties_of_key_versions(n)},
                         {rotated.properties.version, key.properties.version})
        fixture = jwk()
        imported = keys.import_key(name(), fixture)
        self.assertEqual(keys.get_key(imported.name).key.n, fixture.n)

        def remote(key_id):
            self.assertEqual(urlsplit(key_id)[:2], urlsplit(keys.vault_url)[:2])
            return CryptographyClient(key_id, self.credential, **self.options)

        # With keys/get permission the Python SDK optimizes RSA public operations
        # locally. Also exercise those endpoints through the SDK's public pipeline.
        with remote(imported.id) as crypto:
            data = secrets.token_bytes(32)
            digest = hashlib.sha256(data).digest()
            sig = crypto.sign(SignatureAlgorithm.rs256, digest).signature
            self.assertTrue(crypto.verify(SignatureAlgorithm.rs256, digest, sig).is_valid)
            encrypted = crypto.encrypt(EncryptionAlgorithm.rsa_oaep_256, data).ciphertext
            wrapped = crypto.wrap_key(KeyWrapAlgorithm.rsa_oaep_256, data).encrypted_key
            self.assertTrue(crypto.decrypt(EncryptionAlgorithm.rsa_oaep_256, encrypted).plaintext == data)
            self.assertTrue(crypto.unwrap_key(KeyWrapAlgorithm.rsa_oaep_256, wrapped).key == data)

            def encode(value):
                return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")

            def post(op, **payload):
                response = crypto.send_request(HttpRequest("POST", f"{imported.id}/{op}?api-version={VERSION}",
                                                           json=payload))
                self.assertEqual(response.status_code, 200, op)
                return response.json()["value"]

            self.assertIs(post("verify", alg="RS256", digest=encode(digest), value=encode(sig)), True)
            encrypted = post("encrypt", alg="RSA-OAEP-256", value=encode(data))
            wrapped = post("wrapkey", alg="RSA-OAEP-256", value=encode(data))
            self.assertTrue(crypto.decrypt(EncryptionAlgorithm.rsa_oaep_256,
                                           base64.urlsafe_b64decode(encrypted + "===")).plaintext == data)
            self.assertTrue(crypto.unwrap_key(KeyWrapAlgorithm.rsa_oaep_256,
                                              base64.urlsafe_b64decode(wrapped + "===")).key == data)
        denied = keys.create_rsa_key(name(), size=2048, key_operations=["verify"])
        with remote(denied.id) as crypto:
            with self.assertRaises(HttpResponseError) as failure:
                crypto.sign(SignatureAlgorithm.rs256, digest)
            self.assertEqual(failure.exception.status_code, 403)
            self.assertEqual(failure.exception.response.json()["error"]["innererror"]["code"],
                             "KeyOperationForbidden")

    def certificate_lifecycle(self, certs, keys, client):
        policy = CertificatePolicy(issuer_name="Self", subject="CN=azcipher-sdk", exportable=True)
        issued = certs.begin_create_certificate(name(), policy).result()
        self.assertTrue(issued.cer)
        pending = name()
        operation = certs.begin_create_certificate(
            pending, CertificatePolicy(issuer_name="Unknown", subject="CN=azcipher-pending")
        )
        csr = certs.get_certificate_operation(pending).csr
        leaf = sign(bytes(csr))
        merged = certs.merge_certificate(pending, [leaf])
        operation.wait()
        self.assertEqual(merged.cer, leaf)
        material = client.get_secret(issued.name, issued.properties.version)
        n = name()
        imported = certs.import_certificate(n, base64.b64decode(material.value, validate=True))
        version = imported.properties.version

        def verify_family():
            self.assertEqual(certs.get_certificate_version(n, version).cer, issued.cer)
            self.assertEqual(keys.get_key(n, version).id, imported.key_id)
            backing = client.get_secret(n, version)
            self.assertEqual(backing.id, imported.secret_id)
            self.assertTrue(bool(backing.value))

        verify_family()
        certs.begin_delete_certificate(n).result()
        for get in (certs.get_certificate_version, keys.get_key, client.get_secret):
            with self.assertRaises(ResourceNotFoundError):
                get(n, version)
        certs.begin_recover_deleted_certificate(n).result()
        verify_family()
