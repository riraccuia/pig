// Copyright 2026 Riccardo Raccuia
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package controller

import (
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
	"sync"

	"github.com/riraccuia/pig/pkg/certificate"
	"github.com/riraccuia/pig/pkg/common"
	"github.com/riraccuia/pig/pkg/config"
)

func (c *Controller) createClientTLSConfig(cfg *config.TunnelConfig) (*tls.Config, error) {
	tlsCfg := &tls.Config{
		InsecureSkipVerify: cfg.TLSConfig.Insecure,
		MinVersion:         tls.VersionTLS13,
	}

	if err := c.configureClientMTLS(cfg.Trust, tlsCfg); err != nil {
		return nil, fmt.Errorf("failed to configure client MTLS: %w", err)
	}

	return tlsCfg, nil
}

func (c *Controller) createServerTLSConfig(cfg *config.TunnelConfig, logger common.Logger) (*serverTLSConfig, error) {
	tlsCfg := &tls.Config{
		InsecureSkipVerify: cfg.TLSConfig.Insecure,
		MinVersion:         tls.VersionTLS13,
	}

	if err := c.configureServerMTLS(cfg.Trust, tlsCfg); err != nil {
		return nil, fmt.Errorf("failed to configure server MTLS: %w", err)
	}

	if cfg.TLSConfig.CertFile != "" {
		cert, err := tls.LoadX509KeyPair(cfg.TLSConfig.CertFile, cfg.TLSConfig.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("failed to load TLS certificate: %w", err)
		}
		tlsCfg.Certificates = []tls.Certificate{cert}
	}

	return newServerTLSConfig(tlsCfg, logger), nil
}

func (c *Controller) configureClientMTLS(cfg *config.TrustConfig, tlsConfig *tls.Config) error {
	if cfg == nil || cfg.MTLS == nil {
		return nil
	}

	mtls := cfg.MTLS
	if mtls.CertFile != "" {
		cert, err := tls.LoadX509KeyPair(mtls.CertFile, mtls.KeyFile)
		if err != nil {
			return fmt.Errorf("failed to load TLS certificate: %w", err)
		}
		tlsConfig.Certificates = []tls.Certificate{cert}
	}

	if mtls.TrustPEM == "" {
		return nil
	}

	c.logger.Info("Configuring peer trust for outbound TLS")

	ca, err := os.ReadFile(mtls.TrustPEM)
	if err != nil {
		return fmt.Errorf("failed to read CA file: %w", err)
	}
	tlsConfig.RootCAs = x509.NewCertPool()
	if !tlsConfig.RootCAs.AppendCertsFromPEM(ca) {
		return fmt.Errorf("failed to append CA certs to pool")
	}

	return nil
}

func (c *Controller) configureServerMTLS(cfg *config.TrustConfig, tlsConfig *tls.Config) error {
	if cfg == nil || cfg.MTLS == nil {
		return nil
	}

	mtls := cfg.MTLS
	if mtls.TrustPEM == "" {
		return nil
	}

	c.logger.Info("Configuring peer trust for inbound TLS")

	ca, err := os.ReadFile(mtls.TrustPEM)
	if err != nil {
		return fmt.Errorf("failed to read CA file: %w", err)
	}

	tlsConfig.ClientCAs = x509.NewCertPool()
	if !tlsConfig.ClientCAs.AppendCertsFromPEM(ca) {
		return fmt.Errorf("failed to append CA certs to pool")
	}
	tlsConfig.ClientAuth = tls.RequireAndVerifyClientCert

	return nil
}

type serverTLSConfig struct {
	base   *tls.Config
	logger common.Logger

	mu       sync.RWMutex
	forGoTLS *tls.Config
	forDTLS  *tls.Config
}

func newServerTLSConfig(base *tls.Config, logger common.Logger) *serverTLSConfig {
	return &serverTLSConfig{
		base:   base,
		logger: logger,
	}
}

func (s *serverTLSConfig) ForProto(proto string) (*tls.Config, error) {
	switch proto {
	case string(config.TransportDTLS):
		return s.ForDTLS()
	case string(config.TransportWG):
		return nil, nil
	default:
		return s.ForGoTLS()
	}
}

func (s *serverTLSConfig) ForGoTLS() (*tls.Config, error) {
	s.mu.RLock()
	out := s.forGoTLS
	s.mu.RUnlock()
	if out != nil {
		return out, nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.forGoTLS != nil {
		return s.forGoTLS, nil
	}

	cfg, err := s.buildTLSConfig("ML-DSA", certificate.GenerateMLDSACertificate)
	if err != nil {
		return nil, err
	}
	s.forGoTLS = cfg
	return s.forGoTLS, nil
}

func (s *serverTLSConfig) ForDTLS() (*tls.Config, error) {
	s.mu.RLock()
	out := s.forDTLS
	s.mu.RUnlock()
	if out != nil {
		return out, nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.forDTLS != nil {
		return s.forDTLS, nil
	}

	cfg, err := s.buildTLSConfig("RSA", certificate.GenerateRSACertificate)
	if err != nil {
		return nil, err
	}
	s.forDTLS = cfg
	return s.forDTLS, nil
}

func (s *serverTLSConfig) buildTLSConfig(kind string, generate func() (*tls.Certificate, error)) (*tls.Config, error) {
	if len(s.base.Certificates) > 0 {
		return s.base, nil
	}

	outConfig := s.base.Clone()

	s.logger.Infof("Generating self-signed %s TLS certificate", kind)
	cert, err := generate()
	if err != nil {
		return nil, fmt.Errorf("failed to generate %s TLS certificate: %w", kind, err)
	}
	outConfig.Certificates = []tls.Certificate{*cert}
	s.logger.Infof("Certificate generated | %s", certificateInfo(cert))
	return outConfig, nil
}

func certificateInfo(cert *tls.Certificate) string {
	if len(cert.Certificate) == 0 {
		return "No certificate"
	}

	crt, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return "Failed to parse certificate"
	}

	pubKeyAlg := crt.PublicKeyAlgorithm.String()
	sigAlg := crt.SignatureAlgorithm.String()

	var keySize string
	switch pubKey := crt.PublicKey.(type) {
	case *rsa.PublicKey:
		keySize = fmt.Sprintf(", %d bits", pubKey.N.BitLen())
	case *mldsa.PublicKey:
		keySize = fmt.Sprintf(", %d bits", pubKey.Parameters().PublicKeySize())
	default:
		keySize = ", unknown key size"
	}

	return fmt.Sprintf("Public key algorithm: %s, Signature algorithm: %s%s", pubKeyAlg, sigAlg, keySize)
}
