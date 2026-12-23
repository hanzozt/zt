package routes

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/hanzozt/edge-api/rest_client_api_server/operations/enroll"
	"github.com/hanzozt/edge-api/rest_model"
	"github.com/hanzozt/zt/v2/common/cert"
	"github.com/hanzozt/zt/v2/controller/change"
	"github.com/hanzozt/zt/v2/controller/env"
	"github.com/hanzozt/zt/v2/controller/model"
	"github.com/stretchr/testify/require"
)

func selfSignedCert(t *testing.T, cn string) *x509.Certificate {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	result, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return result
}

// TLS proves possession of the first certificate only, so a victim's certificate appended
// to an attacker's chain must not select the victim's enrollment.
func TestExtendRouterEnrollmentUsesProvenCertificate(t *testing.T) {
	ctx := model.NewTestContext(t)
	defer ctx.Cleanup()

	victim := selfSignedCert(t, "victim")
	fingerprint := fmt.Sprintf("%x", sha1.Sum(victim.Raw))
	router := &model.TransitRouter{Name: "victim", Fingerprint: &fingerprint}
	require.NoError(t, ctx.GetManagers().TransitRouter.Create(router, change.New()))

	ae := &env.AppEnv{Managers: ctx.GetManagers(), FingerprintGenerator: cert.NewFingerprintGenerator()}

	req := httptest.NewRequest(http.MethodPost, "/enroll/extend/router", nil)
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{selfSignedCert(t, "attacker"), victim}}
	recorder := httptest.NewRecorder()
	csr := "attacker csr"

	(&EnrollRouter{}).extendRouterEnrollment(ae, ae.CreateRequestContext(recorder, req), enroll.ExtendRouterEnrollmentParams{
		RouterExtendEnrollmentRequest: &rest_model.RouterExtendEnrollmentRequest{CertCsr: &csr, ServerCertCsr: &csr},
	})

	require.Equal(t, http.StatusUnauthorized, recorder.Code, recorder.Body.String())
}
