package sdkmatrix

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/log"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azcertificates"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azkeys"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azsecrets"
)

const apiVersion = "7.5"

// Never resolve an arbitrary host from an identity fallback or a nextLink.
// Named localhost vaults keep their TLS hostname but dial loopback directly.
func dialLoopback(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		host = "127.0.0.1"
	} else if !net.ParseIP(host).IsLoopback() {
		return nil, errors.New("matrix transport only dials loopback")
	}
	return (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort(host, port))
}

type suite struct {
	*testing.T
	ctx     context.Context
	prefix  string
	secrets *azsecrets.Client
	keys    *azkeys.Client
	certs   *azcertificates.Client
}

func (s suite) ok(err error) {
	s.Helper()
	if err != nil {
		// SDK error strings can include a response body or identity diagnostics.
		s.Fatalf("operation failed (%T)", err)
	}
}

func (s suite) require(ok bool, message string) {
	s.Helper()
	if !ok {
		s.Fatal(message)
	}
}

func (s suite) rejected(err error, status int, code string) {
	s.Helper()
	var response *azcore.ResponseError
	s.require(errors.As(err, &response) && response.StatusCode == status && response.ErrorCode == code, "unexpected service error")
}

// The Go SDK exposes pagers but no page-size option. Ask for one item on the
// first request; continuation requests still come from the SDK's own pager.
type pageSize struct{}

func (pageSize) Do(req *policy.Request) (*http.Response, error) {
	u := req.Raw().URL
	q := u.Query()
	if req.Raw().Method == http.MethodGet && (u.Path == "/secrets" || strings.HasSuffix(u.Path, "/versions")) &&
		len(q) == 1 && q.Has("api-version") {
		q.Set("maxresults", "1")
		u.RawQuery = q.Encode()
	}
	return req.Next()
}

func TestSDKMatrix(t *testing.T) {
	log.SetListener(nil)
	gate := os.Getenv("AZCIPHER_GATE")
	if gate == "" {
		gate = "v0.1.0"
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	s := suite{T: t, ctx: ctx, prefix: "go-" + strings.ToLower(rand.Text()[:12])}
	s.require(gate == "v0.1.0" || gate == "v0.2.0" || gate == "v0.3.0", "invalid gate")
	control := os.Getenv("AZCIPHER_CONTROL")
	s.require(control == "positive" || control == "challenge" || control == "tls", "invalid control")
	vault := os.Getenv("AZCIPHER_URL")
	s.require(vault != "" && os.Getenv("IDENTITY_HEADER") != "", "matrix environment required")
	// The shared runner supplies a numeric loopback HTTP observer. Check it
	// here too: the default identity transport is separate from the vault's.
	id, err := url.Parse(os.Getenv("IDENTITY_ENDPOINT"))
	s.require(err == nil && id.Scheme == "http" && net.ParseIP(id.Hostname()).IsLoopback() &&
		id.User == nil && id.Fragment == "" && id.RawQuery == "", "local identity observer required")
	for _, key := range []string{"IDENTITY_SERVER_THUMBPRINT", "MSI_ENDPOINT", "MSI_SECRET", "IMDS_ENDPOINT", "AZURE_POD_IDENTITY_AUTHORITY_HOST"} {
		s.require(os.Getenv(key) == "", "competing identity environment")
	}
	ca, err := os.ReadFile(os.Getenv("SSL_CERT_FILE"))
	s.ok(err)
	roots := x509.NewCertPool()
	s.require(roots.AppendCertsFromPEM(ca), "invalid CA bundle")
	client := &http.Client{
		Transport:     &http.Transport{DialContext: dialLoopback, TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Timeout:       20 * time.Second,
	}
	defer client.CloseIdleConnections()
	options := azcore.ClientOptions{Transport: client, Retry: policy.RetryOptions{MaxRetries: -1}}
	credential, err := azidentity.NewManagedIdentityCredential(nil)
	s.ok(err)
	options.APIVersion = apiVersion
	options.PerCallPolicies = []policy.Policy{pageSize{}}
	override := control != "challenge"
	s.secrets, err = azsecrets.NewClient(vault, credential, &azsecrets.ClientOptions{ClientOptions: options, DisableChallengeResourceVerification: override})
	s.ok(err)
	if control != "positive" {
		_, err = s.secrets.GetSecret(ctx, "matrix-control", "", nil)
		if control == "tls" {
			var unknown x509.UnknownAuthorityError
			s.require(errors.As(err, &unknown), "expected untrusted certificate authority")
		} else {
			const mismatch = `challenge resource "https://vault.azure.net" doesn't match the requested domain.`
			s.require(err != nil && strings.Contains(err.Error(), mismatch), "expected SDK challenge resource mismatch")
		}
		return
	}

	s.secretLifecycle()
	if gate == "v0.1.0" {
		return
	}
	s.keys, err = azkeys.NewClient(vault, credential, &azkeys.ClientOptions{ClientOptions: options, DisableChallengeResourceVerification: true})
	s.ok(err)
	s.keyLifecycle()
	if gate == "v0.3.0" {
		s.certs, err = azcertificates.NewClient(vault, credential, &azcertificates.ClientOptions{ClientOptions: options, DisableChallengeResourceVerification: true})
		s.ok(err)
		s.certificateLifecycle()
	}
}
