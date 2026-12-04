# /// script
# requires-python = ">=3.11"
# dependencies = ["azure-keyvault-keys==4.12.0", "azure-storage-blob==12.31.1"]
# ///
"""Upload client-encrypted bytes to local Azuifer, then decrypt the download."""

import base64
import json
import os
import time
from uuid import uuid4

from azure.core.credentials import AccessToken
from azure.keyvault.keys import KeyClient
from azure.keyvault.keys.crypto import CryptographyClient, KeyWrapAlgorithm
from azure.storage.blob import BlobServiceClient


class LocalCredential:
    """Unsigned, in-memory test identity for Azcipher's loopback basic mode."""

    def get_token(self, *scopes, **kwargs):
        expires = int(time.time()) + 600

        def segment(claims):
            return base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b"=").decode()

        return AccessToken(f"{segment({'alg': 'none'})}.{segment({'exp': expires})}.", expires)


class WrappingKey:
    """Adapt Key Vault's crypto results to the Blob SDK's key wrapper protocol."""

    def __init__(self, client):
        self.client = client

    def get_kid(self):
        return self.client.key_id

    def get_key_wrap_algorithm(self):
        return KeyWrapAlgorithm.rsa_oaep_256.value

    def wrap_key(self, key):
        return self.client.wrap_key(KeyWrapAlgorithm.rsa_oaep_256, key).encrypted_key

    def unwrap_key(self, key, algorithm):
        if algorithm != self.get_key_wrap_algorithm():
            raise ValueError("Unexpected wrapping algorithm in blob metadata")
        return self.client.unwrap_key(KeyWrapAlgorithm.rsa_oaep_256, key).key


def main():
    credential = LocalCredential()
    options = dict(verify_challenge_resource=False, api_version="7.5",
                   connection_verify=os.environ["AZCIPHER_CA_FILE"])
    account = "devstoreaccount1"
    payload = b"synthetic client-side encryption example"
    with KeyClient("https://127.0.0.1:10020", credential, **options) as vault:
        key_id = vault.get_key("cmk").id  # Store the versioned key ID in blob metadata.
    with (
        CryptographyClient(key_id, credential, **options) as crypto,
        BlobServiceClient(
            f"http://127.0.0.1:10000/{account}", credential=os.environ["AZUIFER_ACCOUNT_KEY"],
            key_encryption_key=WrappingKey(crypto), require_encryption=True, encryption_version="2.0",
        ) as blobs,
    ):
        container = blobs.create_container("cse-" + uuid4().hex)
        try:
            blob = container.get_blob_client("sample")
            blob.upload_blob(payload)
            properties = blob.get_blob_properties()
            if "encryptiondata" not in properties.metadata or properties.size <= len(payload):
                raise RuntimeError("Blob has no encrypted envelope")
            if blob.download_blob().readall() != payload:
                raise RuntimeError("Decrypted blob does not match the upload")
        finally:
            container.delete_container()
    print("Encrypted blob round trip passed")


if __name__ == "__main__":
    main()
