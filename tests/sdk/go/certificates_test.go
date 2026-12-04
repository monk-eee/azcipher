package sdkmatrix

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/to"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azcertificates"
)

func (s suite) signCSR(der []byte) [][]byte {
	csr, err := x509.ParseCertificateRequest(der)
	s.ok(err)
	s.ok(csr.CheckSignature())
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	s.ok(err)
	now := time.Now()
	ca := &x509.Certificate{
		Subject: pkix.Name{CommonName: "SDK test issuer"}, SerialNumber: big.NewInt(1),
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(48 * time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign,
	}
	root, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	s.ok(err)
	leaf := &x509.Certificate{
		Subject: csr.Subject, SerialNumber: big.NewInt(2), NotBefore: ca.NotBefore,
		NotAfter: now.Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
	}
	signed, err := x509.CreateCertificate(rand.Reader, leaf, ca, csr.PublicKey, caKey)
	s.ok(err)
	return [][]byte{signed, root}
}

func (s suite) family(name string, cert azcertificates.Certificate) string {
	s.require(cert.ID != nil && cert.KID != nil && cert.SID != nil && cert.ID.Name() == name, "missing managed certificate IDs")
	v := cert.ID.Version()
	s.require(v != "" && cert.KID.Version() == v && cert.SID.Version() == v, "managed versions differ")
	leaf, err := x509.ParseCertificate(cert.CER)
	s.ok(err)
	key, err := s.keys.GetKey(s.ctx, name, v, nil)
	s.ok(err)
	pub, ok := leaf.PublicKey.(*rsa.PublicKey)
	s.require(ok && key.Key != nil && key.Key.KID != nil && string(*key.Key.KID) == string(*cert.KID) &&
		key.Managed != nil && *key.Managed && bytes.Equal(pub.N.Bytes(), key.Key.N), "wrong managed key")
	secret, err := s.secrets.GetSecret(s.ctx, name, v, nil)
	s.ok(err)
	s.require(secret.ID != nil && string(*secret.ID) == string(*cert.SID) && secret.Managed != nil && *secret.Managed &&
		secret.Value != nil && *secret.Value != "", "wrong managed secret")
	return *secret.Value
}

func (s suite) certificateLifecycle() {
	create := func(name, issuer string) {
		policy := &azcertificates.CertificatePolicy{
			IssuerParameters:          &azcertificates.IssuerParameters{Name: &issuer},
			X509CertificateProperties: &azcertificates.X509CertificateProperties{Subject: to.Ptr("CN=" + name)},
			KeyProperties: &azcertificates.KeyProperties{
				KeyType: to.Ptr(azcertificates.KeyTypeRSA), KeySize: to.Ptr(int32(2048)), Exportable: to.Ptr(true),
			},
			SecretProperties: &azcertificates.SecretProperties{ContentType: to.Ptr("application/x-pkcs12")},
		}
		_, err := s.certs.CreateCertificate(s.ctx, name, azcertificates.CreateCertificateParameters{CertificatePolicy: policy}, nil)
		s.ok(err)
	}
	selfName := s.prefix + "-self"
	create(selfName, "Self")
	self, err := s.certs.GetCertificate(s.ctx, selfName, "", nil)
	s.ok(err)
	leaf, err := x509.ParseCertificate(self.CER)
	s.ok(err)
	s.require(leaf.Subject.CommonName == selfName && bytes.Equal(leaf.RawIssuer, leaf.RawSubject), "wrong self-issued leaf")
	s.ok(leaf.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature))
	pfx := s.family(selfName, self.Certificate)

	pendingName := s.prefix + "-pending"
	create(pendingName, "Unknown")
	pending, err := s.certs.GetCertificateOperation(s.ctx, pendingName, nil)
	s.ok(err)
	chain := s.signCSR(pending.CSR)
	merged, err := s.certs.MergeCertificate(s.ctx, pendingName, azcertificates.MergeCertificateParameters{X509Certificates: chain}, nil)
	s.ok(err)
	s.require(bytes.Equal(merged.CER, chain[0]), "merge did not install signed leaf")
	s.family(pendingName, merged.Certificate)

	name := s.prefix + "-import"
	imported, err := s.certs.ImportCertificate(s.ctx, name, azcertificates.ImportCertificateParameters{
		Base64EncodedCertificate: &pfx,
	}, nil)
	s.ok(err)
	s.require(bytes.Equal(imported.CER, self.CER), "imported certificate differs")
	s.family(name, imported.Certificate)
	version := imported.ID.Version()
	_, err = s.certs.DeleteCertificate(s.ctx, name, nil)
	s.ok(err)
	_, err = s.certs.GetDeletedCertificate(s.ctx, name, nil)
	s.ok(err)
	_, err = s.certs.GetCertificate(s.ctx, name, version, nil)
	s.rejected(err, 404, "CertificateNotFound")
	_, err = s.keys.GetKey(s.ctx, name, version, nil)
	s.rejected(err, 404, "KeyNotFound")
	_, err = s.secrets.GetSecret(s.ctx, name, version, nil)
	s.rejected(err, 404, "SecretNotFound")
	_, err = s.certs.RecoverDeletedCertificate(s.ctx, name, nil)
	s.ok(err)
	recovered, err := s.certs.GetCertificate(s.ctx, name, version, nil)
	s.ok(err)
	s.require(recovered.ID != nil && *recovered.ID == *imported.ID && bytes.Equal(recovered.CER, imported.CER), "recovery changed certificate")
	s.family(name, recovered.Certificate)
}
