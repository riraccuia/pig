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

package jwt

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/golang-jwt/jwt/v5"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/riraccuia/pig/pkg/auth"
	"github.com/riraccuia/pig/pkg/common"
)

var (
	ErrInvalidToken   = errors.New("invalid token")
	ErrInvalidKey     = errors.New("invalid key")
	ErrUnsupportedAlg = errors.New("unsupported signing algorithm")
	ErrNoValidKey     = errors.New("no valid key found")
)

// supportedAlgorithms maps JWT 'alg' values to their validation functions.
var supportedAlgorithms = map[string]func(token *jwt.Token) bool{
	"ML-DSA-44": isMLDSA,
	"ML-DSA-65": isMLDSA,
	"ML-DSA-87": isMLDSA,
	"RS256":     isRSA,
	"RS384":     isRSA,
	"RS512":     isRSA,
	"ES256":     isECDSA,
	"ES384":     isECDSA,
	"ES512":     isECDSA,
	"EdDSA":     isEdDSA,
}

var validMethods = []string{
	"ML-DSA-44", "ML-DSA-65", "ML-DSA-87",
	"RS256", "RS384", "RS512",
	"ES256", "ES384", "ES512",
	"EdDSA",
}

func isRSA(token *jwt.Token) bool {
	_, ok := token.Method.(*jwt.SigningMethodRSA)
	return ok
}

func isECDSA(token *jwt.Token) bool {
	_, ok := token.Method.(*jwt.SigningMethodECDSA)
	return ok
}

func isEdDSA(token *jwt.Token) bool {
	_, ok := token.Method.(*jwt.SigningMethodEd25519)
	return ok
}

func isMLDSA(token *jwt.Token) bool {
	_, ok := token.Method.(*jwt.SigningMethodMLDSA)
	return ok
}

// ServerAuthenticator implements JWT token authentication.
type ServerAuthenticator struct {
	keySet jwk.Set
}

// ClientAuthenticator implements client-side JWT token authentication.
type ClientAuthenticator struct {
	token string
}

// NewClientAuthenticator creates a new ClientAuthenticator instance.
func NewClientAuthenticator(token string) (common.Authenticator, error) {
	return &ClientAuthenticator{
		token: token,
	}, nil
}

// Authenticate sends the JWT token to the server.
func (a *ClientAuthenticator) Authenticate(ctx context.Context, rw io.ReadWriter) error {
	_, cancel := auth.BindAuthTimeout(ctx, 0, rw)
	defer cancel()
	return SendToken(rw, a.token)
}

// NewServerAuthenticator creates a new JWTAuthenticator instance.
func NewServerAuthenticator(source string) (common.Authenticator, error) {
	var keySource KeySource

	// Determine the type of source based on the string format/content
	switch {
	case strings.HasPrefix(source, "http://") || strings.HasPrefix(source, "https://"):
		keySource = &JWKSURLSource{Url: source}
	case strings.HasSuffix(source, ".json"):
		keySource = &JWKSFileSource{Path: source}
	default:
		keySource = &FileKeySource{Path: source}
	}

	// Load initial keys
	keySet, err := keySource.LoadKeys(context.Background())
	if err != nil {
		return nil, fmt.Errorf("failed to load keys: %w", err)
	}

	return &ServerAuthenticator{
		keySet: keySet,
	}, nil
}

// validateSigningMethod checks if the token's signing method is supported.
func validateSigningMethod(token *jwt.Token) error {
	alg, ok := token.Header["alg"].(string)
	if !ok {
		return fmt.Errorf("%w: missing or invalid 'alg' header", ErrInvalidToken)
	}

	validator, supported := supportedAlgorithms[alg]
	if !supported {
		return fmt.Errorf("%w: %s", ErrUnsupportedAlg, alg)
	}

	if !validator(token) {
		return fmt.Errorf("%w: token signing method does not match algorithm", ErrInvalidToken)
	}

	return nil
}

// Authenticate performs JWT token authentication.
func (a *ServerAuthenticator) Authenticate(ctx context.Context, rw io.ReadWriter) error {
	ctx, cancel := auth.BindAuthTimeout(ctx, 0, rw)
	defer cancel()

	tokenStr, err := ReadTokenContext(ctx, rw)
	if err != nil {
		return err
	}

	// Parse and validate token with standard validation
	var claims jwt.MapClaims
	token, err := jwt.ParseWithClaims(tokenStr, &claims, func(token *jwt.Token) (any, error) {
		// Validate signing method
		if err := validateSigningMethod(token); err != nil {
			return nil, err
		}

		// Get the appropriate key for verification
		return GetKey(a.keySet, token)
	}, jwt.WithValidMethods(validMethods),
		jwt.WithIssuedAt(),
		jwt.WithExpirationRequired())

	if err != nil {
		return fmt.Errorf("failed to parse token: %w", err)
	}

	if !token.Valid {
		return ErrInvalidToken
	}

	return nil
}

// ReadToken reads a framed JWT token from r.
func ReadToken(r io.Reader) (string, error) {
	buf := make([]byte, 1<<14)
	n, err := r.Read(buf)
	if err != nil {
		return "", fmt.Errorf("failed to read token length: %w", err)
	}
	if n < 2 {
		return "", fmt.Errorf("failed to read token length: short read %d", n)
	}
	tokenLen := int(buf[0])<<8 | int(buf[1])
	if tokenLen+2 > len(buf) {
		return "", fmt.Errorf("failed to read token: short read %d", n)
	}
	got := n
	remaining := tokenLen - n + 2
	for remaining > 0 {
		n, err := r.Read(buf[got : got+remaining])
		if n == 0 && err != nil {
			return "", fmt.Errorf("failed to read token: %w", err)
		}
		got += n
		remaining -= n
	}
	// copy token to a new buffer
	tok := append([]byte{}, buf[2:2+tokenLen]...)
	return string(tok), nil
}

// ReadTokenContext is like ReadToken but returns when ctx is done.
// If the context ends first, the underlying Read may still be blocked until
// the caller closes r.
func ReadTokenContext(ctx context.Context, r io.Reader) (string, error) {
	type result struct {
		tok string
		err error
	}
	ch := make(chan result, 1)
	go func() {
		tok, err := ReadToken(r)
		ch <- result{tok, err}
	}()
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case res := <-ch:
		return res.tok, res.err
	}
}

// SendToken sends a JWT token over the connection.
func SendToken(rw io.ReadWriter, token string) error {
	// convert token to bytes
	tokenBytes := []byte(token)
	tokenLen := len(tokenBytes)
	// serialize token length (2 bytes)
	lenBuf := []byte{byte(tokenLen >> 8), byte(tokenLen)}
	// write token
	outBuf := append(lenBuf, tokenBytes...)
	// write token in chunks of 1024 bytes
	for len(outBuf) > 0 {
		to := min(len(outBuf), 1024)
		n, err := rw.Write(outBuf[:to])
		if err != nil {
			return fmt.Errorf("failed to write token: %w", err)
		}
		outBuf = outBuf[n:]
	}
	return nil
}
