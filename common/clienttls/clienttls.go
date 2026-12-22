// Package clienttls holds the TLS settings for all outbound client connections.
package clienttls

import "crypto/tls"

// MinVersion is the minimum TLS version for outbound HTTPS and gRPC connections.
const MinVersion = tls.VersionTLS13

// Config returns a new tls.Config with MinVersion set.
func Config() *tls.Config {
	return &tls.Config{MinVersion: MinVersion}
}
