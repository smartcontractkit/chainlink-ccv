package httpclient

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestNew_SetsMinTLSVersion(t *testing.T) {
	c := New(time.Second)
	tr, ok := c.Transport.(*http.Transport)
	require.True(t, ok)
	require.Equal(t, uint16(tls.VersionTLS13), tr.TLSClientConfig.MinVersion)
	require.Equal(t, time.Second, c.Timeout)
}

// newTrustingClient returns a New client that trusts the test server certificate.
func newTrustingClient(t *testing.T, srv *httptest.Server) *http.Client {
	t.Helper()
	c := New(5 * time.Second)
	srvTr, ok := srv.Client().Transport.(*http.Transport)
	require.True(t, ok)
	c.Transport.(*http.Transport).TLSClientConfig.RootCAs = srvTr.TLSClientConfig.RootCAs
	return c
}

func TestNew_RejectsTLS12Server(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.TLS = &tls.Config{MaxVersion: tls.VersionTLS12}
	srv.StartTLS()
	defer srv.Close()

	resp, err := newTrustingClient(t, srv).Get(srv.URL)
	if resp != nil {
		_ = resp.Body.Close()
	}
	require.ErrorContains(t, err, "protocol version")
}

func TestNew_AcceptsTLS13Server(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()

	resp, err := newTrustingClient(t, srv).Get(srv.URL)
	require.NoError(t, err)
	_ = resp.Body.Close()
}
