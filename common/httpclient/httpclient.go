// Package httpclient builds HTTP clients that pin the minimum TLS version.
package httpclient

import (
	"net/http"
	"time"

	"github.com/smartcontractkit/chainlink-ccv/common/clienttls"
)

// NewTransport returns a clone of http.DefaultTransport with clienttls.MinVersion set.
// Plain http:// URLs are not affected.
func NewTransport() *http.Transport {
	t, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		t = &http.Transport{Proxy: http.ProxyFromEnvironment}
	}
	t = t.Clone()
	t.TLSClientConfig = clienttls.Config()
	return t
}

// New returns an http.Client with the given timeout and a NewTransport transport.
func New(timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout, Transport: NewTransport()}
}
