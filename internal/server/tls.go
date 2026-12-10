package server

import (
	"crypto/tls"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
)

// tlsCertHolder stores the active TLS certificate atomically so SIGHUP can
// hot-reload rotated certificates without dropping listeners or disrupting
// active TLS handshakes.
type tlsCertHolder struct {
	certPath string
	keyPath  string
	current  atomic.Pointer[tls.Certificate]
}

func loadTLSConfig(certPath, keyPath string) (*tlsCertHolder, *tls.Config, error) {
	certPath = strings.TrimSpace(certPath)
	keyPath = strings.TrimSpace(keyPath)
	if certPath == "" && keyPath == "" {
		return nil, nil, nil
	}
	if certPath == "" || keyPath == "" {
		return nil, nil, errors.New("both --tls-cert and --tls-key must be set together")
	}

	holder := &tlsCertHolder{
		certPath: certPath,
		keyPath:  keyPath,
	}
	if err := holder.reload(); err != nil {
		return nil, nil, err
	}

	return holder, &tls.Config{
		MinVersion:     tls.VersionTLS12,
		GetCertificate: holder.getCertificate,
	}, nil
}

func (h *tlsCertHolder) reload() error {
	cert, err := tls.LoadX509KeyPair(h.certPath, h.keyPath)
	if err != nil {
		return fmt.Errorf("load TLS key pair: %w", err)
	}
	h.current.Store(&cert)
	return nil
}

func (h *tlsCertHolder) getCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	cert := h.current.Load()
	if cert == nil {
		return nil, errors.New("no TLS certificate loaded")
	}
	return cert, nil
}
