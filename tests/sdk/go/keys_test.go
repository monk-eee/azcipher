package sdkmatrix

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"math/big"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/to"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azkeys"
)

func (s suite) keyLifecycle() {
	name := s.prefix + "-key"
	created, err := s.keys.CreateKey(s.ctx, name, azkeys.CreateKeyParameters{
		Kty: to.Ptr(azkeys.KeyTypeRSA), KeySize: to.Ptr(int32(2048)),
	}, nil)
	s.ok(err)
	s.require(created.Key != nil && created.Key.KID != nil && len(created.Key.N) == 256, "missing created RSA key")
	v1 := created.Key.KID.Version()
	got, err := s.keys.GetKey(s.ctx, name, v1, nil)
	s.ok(err)
	s.require(v1 != "" && got.Key != nil && got.Key.KID != nil && *got.Key.KID == *created.Key.KID &&
		bytes.Equal(got.Key.N, created.Key.N), "wrong versioned public key")
	rotated, err := s.keys.RotateKey(s.ctx, name, nil)
	s.ok(err)
	s.require(rotated.Key != nil && rotated.Key.KID != nil && len(rotated.Key.N) == 256 &&
		!bytes.Equal(rotated.Key.N, created.Key.N), "rotation did not generate new material")
	v2 := rotated.Key.KID.Version()
	s.require(v2 != "" && v1 != v2, "rotation did not create a version")
	seen := map[string]bool{}
	pager := s.keys.NewListKeyPropertiesVersionsPager(name, nil)
	for pager.More() {
		page, err := pager.NextPage(s.ctx)
		s.ok(err)
		for _, k := range page.Value {
			s.require(k != nil && k.KID != nil, "missing listed key ID")
			seen[k.KID.Version()] = true
		}
	}
	s.require(seen[v1] && seen[v2], "rotation history missing versions")
	plain := []byte("go-sdk-round-trip")
	digest := sha256.Sum256(plain)
	sign := azkeys.SignParameters{Algorithm: to.Ptr(azkeys.SignatureAlgorithmRS256), Value: digest[:]}
	signed, err := s.keys.Sign(s.ctx, name, v2, sign, nil)
	s.ok(err)
	s.require(len(signed.Result) == 256, "unexpected RSA signature length")
	verified, err := s.keys.Verify(s.ctx, name, v2, azkeys.VerifyParameters{
		Algorithm: sign.Algorithm, Digest: digest[:], Signature: signed.Result,
	}, nil)
	s.ok(err)
	s.require(verified.Value != nil && *verified.Value, "remote signature verification failed")
	op := func(value []byte) azkeys.KeyOperationParameters {
		return azkeys.KeyOperationParameters{Algorithm: to.Ptr(azkeys.EncryptionAlgorithmRSAOAEP256), Value: value}
	}
	cipher, err := s.keys.Encrypt(s.ctx, name, v2, op(plain), nil)
	s.ok(err)
	s.require(len(cipher.Result) == 256, "unexpected RSA ciphertext length")
	clear, err := s.keys.Decrypt(s.ctx, name, v2, op(cipher.Result), nil)
	s.ok(err)
	s.require(bytes.Equal(clear.Result, plain), "remote decrypt did not recover plaintext")
	cek := make([]byte, 32)
	rand.Read(cek)
	wrapped, err := s.keys.WrapKey(s.ctx, name, v2, op(cek), nil)
	s.ok(err)
	s.require(len(wrapped.Result) == 256, "unexpected wrapped key length")
	unwrapped, err := s.keys.UnwrapKey(s.ctx, name, v2, op(wrapped.Result), nil)
	s.ok(err)
	s.require(bytes.Equal(unwrapped.Result, cek), "remote unwrap did not recover key")

	private, err := rsa.GenerateKey(rand.Reader, 2048)
	s.ok(err)
	jwk := azkeys.JSONWebKey{
		Kty: to.Ptr(azkeys.KeyTypeRSA), N: private.N.Bytes(), E: big.NewInt(int64(private.E)).Bytes(),
		D: private.D.Bytes(), P: private.Primes[0].Bytes(), Q: private.Primes[1].Bytes(),
		DP: private.Precomputed.Dp.Bytes(), DQ: private.Precomputed.Dq.Bytes(), QI: private.Precomputed.Qinv.Bytes(),
		KeyOps: []*azkeys.KeyOperation{to.Ptr(azkeys.KeyOperationVerify)},
	}
	importName := s.prefix + "-restricted"
	restricted, err := s.keys.ImportKey(s.ctx, importName, azkeys.ImportKeyParameters{Key: &jwk}, nil)
	s.ok(err)
	s.require(restricted.Key != nil && restricted.Key.KID != nil && restricted.Key.KID.Version() != "" &&
		bytes.Equal(restricted.Key.N, jwk.N), "import returned different public key")
	stored, err := s.keys.GetKey(s.ctx, importName, restricted.Key.KID.Version(), nil)
	s.ok(err)
	s.require(stored.Key != nil && bytes.Equal(stored.Key.N, jwk.N) && bytes.Equal(stored.Key.E, jwk.E), "wrong stored imported key")
	_, err = s.keys.Sign(s.ctx, importName, restricted.Key.KID.Version(), sign, nil)
	s.rejected(err, 403, "Forbidden")
	var response *azcore.ResponseError
	s.require(errors.As(err, &response) && response.RawResponse != nil && response.RawResponse.Body != nil, "missing denial body")
	var denial struct {
		Error struct{ InnerError struct{ Code string } }
	}
	s.ok(json.NewDecoder(response.RawResponse.Body).Decode(&denial))
	s.require(denial.Error.InnerError.Code == "KeyOperationForbidden", "denial unrelated to key operations")
}
