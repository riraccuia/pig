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

package main

import (
	"bufio"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/lestrrat-go/jwx/v4/jwk"
)

var (
	keyFile    string
	algorithm  string
	expiration string
	issuer     string
	subject    string
	unattended bool
)

const (
	helpText = `Usage: signtool [options]

This tool generates JWT tokens signed with ML-DSA, RSA, or ED25519 keys.
Supported algorithms: ML-DSA-44, ML-DSA-65, ML-DSA-87 (default), RS256, RS384, RS512, EdDSA

If no private key is provided, it will help you generate a new key pair.
If -alg is omitted, ML-DSA-87 is used (or inferred from an existing key).

Runs interactively unless the -u flag is provided, in which case -exp, -iss, and -sub are required.

Expiration format examples:
  15m  - 15 minutes
  2h   - 2 hours
  24h  - 1 day
  2d   - 2 days

Options:
`

	minRSAKeySize    = 2048
	maxRSAKeySize    = 8192
	defaultAlgorithm = "ML-DSA-44"
)

type keyType int

const (
	keyTypeMLDSA keyType = iota
	keyTypeRSA
	keyTypeED25519
)

func (kt keyType) String() string {
	switch kt {
	case keyTypeMLDSA:
		return "ML-DSA"
	case keyTypeRSA:
		return "RSA"
	case keyTypeED25519:
		return "ED25519"
	default:
		return "Unknown"
	}
}

func init() {
	flag.StringVar(&keyFile, "key", "", "Path to private key file (will be generated if it doesn't exist)")
	flag.StringVar(&algorithm, "alg", "", "Signing algorithm (ML-DSA-44, ML-DSA-65, ML-DSA-87, RS256, RS384, RS512, EdDSA). Default: ML-DSA-87")
	flag.StringVar(&expiration, "exp", "", "Token expiration (e.g., 15m, 2h, 24h)")
	flag.StringVar(&issuer, "iss", "", "Issuer (iss) claim")
	flag.StringVar(&subject, "sub", "", "Subject (sub) claim")
	flag.BoolVar(&unattended, "u", false, "Run unattended. -exp, -iss, and -sub are required.")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "%s", helpText)
		flag.PrintDefaults()
	}
}

type tokenParams struct {
	issuer    string
	subject   string
	audience  []string
	expiresAt time.Time
	notBefore time.Time
	issuedAt  time.Time
}

func readLine(prompt string) string {
	reader := bufio.NewReader(os.Stdin)
	fmt.Fprint(os.Stderr, prompt)
	text, _ := reader.ReadString('\n')
	return strings.TrimSpace(text)
}

func readMultiLine(prompt string) []string {
	fmt.Fprintln(os.Stderr, prompt)
	fmt.Fprintln(os.Stderr, "(Enter one per line, empty line to finish)")

	var lines []string
	reader := bufio.NewReader(os.Stdin)

	for {
		fmt.Fprint(os.Stderr, "> ")
		text, _ := reader.ReadString('\n')
		text = strings.TrimSpace(text)
		if text == "" {
			break
		}
		lines = append(lines, text)
	}
	return lines
}

func parseExpiration(exp string) (time.Duration, error) {
	// Check for day format (e.g., "10d")
	if len(exp) > 0 && exp[len(exp)-1] == 'd' {
		// Extract the number part
		numStr := exp[:len(exp)-1]
		days, err := strconv.Atoi(numStr)
		if err != nil {
			return 0, fmt.Errorf("invalid day format: %w", err)
		}
		// Convert days to hours (24 hours per day)
		exp = fmt.Sprintf("%dh", days*24)
	}

	duration, err := time.ParseDuration(exp)
	if err != nil {
		return 0, fmt.Errorf("invalid expiration format: %w", err)
	}
	if duration <= 0 {
		return 0, fmt.Errorf("expiration must be positive")
	}
	return duration, nil
}

func promptForExpiration() time.Duration {
	if unattended && expiration == "" {
		fmt.Fprintln(os.Stderr, "Error: expiration is required")
		os.Exit(1)
	}
	if expiration != "" {
		duration, err := parseExpiration(expiration)
		if err == nil {
			return duration
		}
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
	}
	for {
		exp := readLine("Enter token expiration (e.g., 15m, 2h, 24h, 2d): ")
		duration, err := parseExpiration(exp)
		if err == nil {
			return duration
		}
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
	}
}

func validAlgorithms() map[string]bool {
	return map[string]bool{
		"ML-DSA-44": true,
		"ML-DSA-65": true,
		"ML-DSA-87": true,
		"RS256":     true,
		"RS384":     true,
		"RS512":     true,
		"EdDSA":     true,
	}
}

func promptForAlgorithm() string {
	validAlgs := validAlgorithms()
	for {
		alg := readLine(fmt.Sprintf("Enter signing algorithm (ML-DSA-44, ML-DSA-65, ML-DSA-87, RS256, RS384, RS512, EdDSA) [%s]: ", defaultAlgorithm))
		if alg == "" {
			return defaultAlgorithm
		}
		if validAlgs[alg] {
			return alg
		}
		fmt.Fprintln(os.Stderr, "Error: invalid algorithm")
	}
}

func algorithmForKey(key any) (string, error) {
	switch k := key.(type) {
	case *mldsa.PrivateKey:
		return k.PublicKey().Parameters().String(), nil
	case *rsa.PrivateKey:
		return "", fmt.Errorf("RSA key requires an explicit algorithm (RS256, RS384, or RS512)")
	case ed25519.PrivateKey:
		return "EdDSA", nil
	default:
		return "", fmt.Errorf("unsupported key type: %T", key)
	}
}

func mldsaParamsForAlgorithm(alg string) (mldsa.Parameters, error) {
	switch alg {
	case "ML-DSA-44":
		return mldsa.MLDSA44(), nil
	case "ML-DSA-65":
		return mldsa.MLDSA65(), nil
	case "ML-DSA-87":
		return mldsa.MLDSA87(), nil
	default:
		return mldsa.Parameters{}, fmt.Errorf("not an ML-DSA algorithm: %s", alg)
	}
}

func loadPrivateKey(path string) (any, error) {
	keyData, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read private key file: %w", err)
	}

	block, _ := pem.Decode(keyData)
	if block == nil {
		return nil, fmt.Errorf("failed to decode PEM block")
	}

	switch block.Type {
	case "PRIVATE KEY", "RSA PRIVATE KEY":
		key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			// Try PKCS1 for RSA keys
			key, err = x509.ParsePKCS1PrivateKey(block.Bytes)
			if err != nil {
				return nil, fmt.Errorf("failed to parse private key: %w", err)
			}
		}
		return key, nil
	default:
		return nil, fmt.Errorf("unsupported key type: %s", block.Type)
	}
}

func getSigningMethod(alg string, key any) (jwt.SigningMethod, error) {
	switch alg {
	case "ML-DSA-44", "ML-DSA-65", "ML-DSA-87":
		priv, ok := key.(*mldsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("key type does not match algorithm %s", alg)
		}
		params, err := mldsaParamsForAlgorithm(alg)
		if err != nil {
			return nil, err
		}
		if priv.PublicKey().Parameters() != params {
			return nil, fmt.Errorf("ML-DSA key parameters do not match algorithm %s", alg)
		}
		switch alg {
		case "ML-DSA-44":
			return jwt.SigningMethodMLDSA44, nil
		case "ML-DSA-65":
			return jwt.SigningMethodMLDSA65, nil
		default:
			return jwt.SigningMethodMLDSA87, nil
		}
	case "RS256":
		if _, ok := key.(*rsa.PrivateKey); !ok {
			return nil, fmt.Errorf("key type does not match algorithm RS256")
		}
		return jwt.SigningMethodRS256, nil
	case "RS384":
		if _, ok := key.(*rsa.PrivateKey); !ok {
			return nil, fmt.Errorf("key type does not match algorithm RS384")
		}
		return jwt.SigningMethodRS384, nil
	case "RS512":
		if _, ok := key.(*rsa.PrivateKey); !ok {
			return nil, fmt.Errorf("key type does not match algorithm RS512")
		}
		return jwt.SigningMethodRS512, nil
	case "EdDSA":
		if _, ok := key.(ed25519.PrivateKey); !ok {
			return nil, fmt.Errorf("key type does not match algorithm EdDSA")
		}
		return jwt.SigningMethodEdDSA, nil
	default:
		return nil, fmt.Errorf("unsupported algorithm: %s", alg)
	}
}

func promptForTokenParams() *tokenParams {
	now := time.Now()

	params := &tokenParams{
		issuedAt:  now,
		notBefore: now,
		issuer:    issuer,
		subject:   subject,
	}

	if unattended && params.issuer == "" {
		fmt.Fprintln(os.Stderr, "Error: issuer is required")
		os.Exit(1)
	}

	if unattended && params.subject == "" {
		fmt.Fprintln(os.Stderr, "Error: subject is required")
		os.Exit(1)
	}

	if params.issuer == "" {
		params.issuer = readLine("Enter issuer (iss): ")
	}

	if params.subject == "" {
		params.subject = readLine("Enter subject (sub): ")
	}

	if !unattended {
		params.audience = readMultiLine("Enter audience values (aud)")
	}

	duration := promptForExpiration()
	params.expiresAt = now.Add(duration)

	var nbf string
	if !unattended {
		nbf = readLine("Enter not-before offset in minutes (0 for now): ")
	}
	if offset, err := strconv.Atoi(nbf); err == nil && offset > 0 {
		params.notBefore = now.Add(time.Duration(offset) * time.Minute)
	}

	return params
}

func generateToken(key any, method jwt.SigningMethod, params *tokenParams) (string, error) {
	claims := jwt.RegisteredClaims{
		Issuer:    params.issuer,
		Subject:   params.subject,
		Audience:  params.audience,
		ExpiresAt: jwt.NewNumericDate(params.expiresAt),
		NotBefore: jwt.NewNumericDate(params.notBefore),
		IssuedAt:  jwt.NewNumericDate(params.issuedAt),
	}

	wk, err := jwk.Import[jwk.Key](key)
	if err != nil {
		return "", fmt.Errorf("failed to create JWK: %w", err)
	}

	err = jwk.AssignKeyID(wk)
	if err != nil {
		return "", fmt.Errorf("failed to assign key ID: %w", err)
	}

	kid, ok := wk.KeyID()
	if !ok {
		return "", fmt.Errorf("key ID is not set")
	}

	token := jwt.NewWithClaims(method, claims)
	token.Header["kid"] = kid

	return token.SignedString(key)
}

func keyTypeForAlgorithm(alg string) (keyType, error) {
	switch alg {
	case "ML-DSA-44", "ML-DSA-65", "ML-DSA-87":
		return keyTypeMLDSA, nil
	case "RS256", "RS384", "RS512":
		return keyTypeRSA, nil
	case "EdDSA":
		return keyTypeED25519, nil
	default:
		return 0, fmt.Errorf("invalid algorithm: %s", alg)
	}
}

func promptForKeyType() keyType {
	if algorithm != "" {
		kt, err := keyTypeForAlgorithm(algorithm)
		if err == nil {
			return kt
		}
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		if unattended {
			os.Exit(1)
		}
	}

	if unattended {
		return keyTypeMLDSA
	}

	fmt.Fprintln(os.Stderr, "\nAvailable key types:")
	fmt.Fprintln(os.Stderr, "1. ML-DSA  (Supports ML-DSA-44, ML-DSA-65, ML-DSA-87) [default]")
	fmt.Fprintln(os.Stderr, "2. RSA     (Supports RS256, RS384, RS512)")
	fmt.Fprintln(os.Stderr, "3. ED25519 (Supports EdDSA)")

	for {
		choice := readLine("\nSelect key type (1-3) [1]: ")
		switch choice {
		case "", "1":
			return keyTypeMLDSA
		case "2":
			return keyTypeRSA
		case "3":
			return keyTypeED25519
		default:
			fmt.Fprintln(os.Stderr, "Invalid choice. Please select 1, 2, or 3.")
		}
	}
}

func promptForRSAKeySize() int {
	for {
		sizeStr := readLine(fmt.Sprintf("Enter RSA key size (%d-%d bits): ", minRSAKeySize, maxRSAKeySize))
		size, err := strconv.Atoi(sizeStr)
		if err != nil || size < minRSAKeySize || size > maxRSAKeySize {
			fmt.Fprintf(os.Stderr, "Invalid key size. Must be between %d and %d bits.\n", minRSAKeySize, maxRSAKeySize)
			continue
		}
		return size
	}
}

func promptForMLDSAAlgorithm() string {
	if algorithm != "" {
		if _, err := mldsaParamsForAlgorithm(algorithm); err == nil {
			return algorithm
		}
	}
	if unattended {
		return defaultAlgorithm
	}

	for {
		alg := readLine(fmt.Sprintf("Enter ML-DSA parameter set (ML-DSA-44, ML-DSA-65, ML-DSA-87) [%s]: ", defaultAlgorithm))
		if alg == "" {
			return defaultAlgorithm
		}
		if _, err := mldsaParamsForAlgorithm(alg); err == nil {
			return alg
		}
		fmt.Fprintln(os.Stderr, "Invalid parameter set. Must be ML-DSA-44, ML-DSA-65, or ML-DSA-87.")
	}
}

func promptForKeyPath() string {
	defaultDir := "keys"
	defaultPath := filepath.Join(defaultDir, "private.pem")

	for {
		path := readLine(fmt.Sprintf("Enter path to save private key (default: %s): ", defaultPath))
		if path == "" {
			path = defaultPath
			// Only create the default directory if using the default path
			if err := os.MkdirAll(defaultDir, 0755); err != nil {
				fmt.Fprintf(os.Stderr, "Failed to create directory %s: %v\nUsing current directory instead.\n", defaultDir, err)
				path = "private.pem"
			}
		}

		// Check if file already exists
		if _, err := os.Stat(path); err == nil {
			confirm := readLine(fmt.Sprintf("File %s already exists. Overwrite? (y/N): ", path))
			if !strings.EqualFold(confirm, "y") {
				continue
			}
		}

		// Ensure the directory exists for the chosen path
		dir := filepath.Dir(path)
		if dir != "." {
			if err := os.MkdirAll(dir, 0755); err != nil {
				fmt.Fprintf(os.Stderr, "Failed to create directory %s: %v\n", dir, err)
				continue
			}
		}

		return path
	}
}

func generateKeyPair(kt keyType, rsaKeySize int, mldsaParams mldsa.Parameters) (any, any, error) {
	switch kt {
	case keyTypeMLDSA:
		privateKey, err := mldsa.GenerateKey(mldsaParams)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to generate ML-DSA key: %w", err)
		}
		return privateKey, privateKey.PublicKey(), nil

	case keyTypeRSA:
		privateKey, err := rsa.GenerateKey(rand.Reader, rsaKeySize)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to generate RSA key: %w", err)
		}
		return privateKey, &privateKey.PublicKey, nil

	case keyTypeED25519:
		publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to generate ED25519 key: %w", err)
		}
		return privateKey, publicKey, nil

	default:
		return nil, nil, fmt.Errorf("unsupported key type: %s", kt)
	}
}

func saveKeyPair(privateKey, publicKey any, privatePath string) error {
	dir, _ := filepath.Split(privatePath)
	publicPath := filepath.Join(dir, "public.pem")

	privPEM, err := encodeKeyToPEM(privateKey)
	if err != nil {
		return err
	}
	if err := os.WriteFile(privatePath, privPEM, 0600); err != nil {
		return fmt.Errorf("failed to save private key: %w", err)
	}

	pubPEM, err := encodeKeyToPEM(publicKey)
	if err != nil {
		return err
	}
	if err := os.WriteFile(publicPath, pubPEM, 0644); err != nil {
		return fmt.Errorf("failed to save public key: %w", err)
	}

	fmt.Fprintf(os.Stderr, "Key pair generated:\n  Private key: %s\n  Public key: %s\n\n", privatePath, publicPath)
	return nil
}

func promptForKeyStorage() bool {
	for {
		response := readLine("Do you want to save the generated key pair to files? (y/N): ")
		switch strings.ToLower(response) {
		case "y", "yes":
			return true
		case "", "n", "no":
			return false
		default:
			fmt.Fprintln(os.Stderr, "Please answer 'y' for yes or 'n' for no")
		}
	}
}

func encodeKeyToPEM(key any) ([]byte, error) {
	var (
		der []byte
		typ string
		err error
	)

	switch k := key.(type) {
	case *mldsa.PublicKey, *rsa.PublicKey, ed25519.PublicKey:
		der, err = x509.MarshalPKIXPublicKey(k)
		typ = "PUBLIC KEY"
	case *mldsa.PrivateKey, *rsa.PrivateKey, ed25519.PrivateKey:
		der, err = x509.MarshalPKCS8PrivateKey(k)
		typ = "PRIVATE KEY"
	default:
		return nil, fmt.Errorf("unsupported key type: %T", key)
	}
	if err != nil {
		return nil, fmt.Errorf("failed to marshal %T: %w", key, err)
	}

	return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), nil
}

func getOrGenerateKey(keyPath string) (any, any, error) {
	// Try to load existing key if path is provided
	if keyPath != "" {
		if key, err := loadPrivateKey(keyPath); err == nil {
			switch k := key.(type) {
			case *mldsa.PrivateKey:
				return key, k.PublicKey(), nil
			case *rsa.PrivateKey:
				return key, &k.PublicKey, nil
			case ed25519.PrivateKey:
				return key, k.Public(), nil
			default:
				return nil, nil, fmt.Errorf("unsupported key type: %T", key)
			}
		}
	}

	// Key doesn't exist or wasn't specified, prompt for generation
	fmt.Fprintln(os.Stderr, "\nNo valid private key found. Let's generate a new key pair.")

	kt := promptForKeyType()

	var rsaKeySize int
	if kt == keyTypeRSA {
		if unattended {
			return nil, nil, fmt.Errorf("RSA key generation requires interactive key size selection, or provide an existing -key")
		}
		rsaKeySize = promptForRSAKeySize()
	}

	mldsaParams := mldsa.MLDSA87()
	if kt == keyTypeMLDSA {
		alg := promptForMLDSAAlgorithm()
		params, err := mldsaParamsForAlgorithm(alg)
		if err != nil {
			return nil, nil, err
		}
		mldsaParams = params
		algorithm = alg
	}

	privateKey, publicKey, err := generateKeyPair(kt, rsaKeySize, mldsaParams)
	if err != nil {
		return nil, nil, err
	}

	if unattended {
		if keyPath == "" {
			return nil, nil, fmt.Errorf("key path (-key) is required in unattended mode when generating a new key pair")
		}
		if err := saveKeyPair(privateKey, publicKey, keyPath); err != nil {
			return nil, nil, err
		}
		return privateKey, publicKey, nil
	}

	// Ask if user wants to save the keys
	if promptForKeyStorage() {
		savePath := keyPath
		if savePath == "" {
			savePath = promptForKeyPath()
		}
		if err := saveKeyPair(privateKey, publicKey, savePath); err != nil {
			return nil, nil, err
		}
		return privateKey, publicKey, nil
	}

	// Display public key in PEM format
	pubPemBytes, err := encodeKeyToPEM(publicKey)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Warning: Failed to encode public key: %v\n", err)
		return nil, nil, err
	}

	fmt.Fprintf(os.Stderr, "\nGenerated public key (save this for verification):\n%s\n", string(pubPemBytes))

	// Display private key in PEM format
	privPemBytes, err := encodeKeyToPEM(privateKey)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Warning: Failed to encode private key: %v\n", err)
		return nil, nil, err
	}

	fmt.Fprintf(os.Stderr, "\nGenerated private key (save this for future use):\n%s\n", string(privPemBytes))

	return privateKey, publicKey, nil
}

func resolveAlgorithm(key any) (string, error) {
	if algorithm != "" {
		if !validAlgorithms()[algorithm] {
			return "", fmt.Errorf("unsupported algorithm: %s", algorithm)
		}
		return algorithm, nil
	}

	inferred, err := algorithmForKey(key)
	if err == nil {
		return inferred, nil
	}
	if unattended {
		return "", fmt.Errorf("algorithm is required: %w", err)
	}
	return promptForAlgorithm(), nil
}

func main() {
	flag.Parse()

	// Get or generate private key
	privateKey, _, err := getOrGenerateKey(keyFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error with private key: %v\n", err)
		os.Exit(1)
	}

	algorithm, err = resolveAlgorithm(privateKey)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}

	method, err := getSigningMethod(algorithm, privateKey)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}

	params := promptForTokenParams()

	token, err := generateToken(privateKey, method, params)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error generating token: %v\n", err)
		os.Exit(1)
	}

	fmt.Fprintf(os.Stdout, "%s\n", token)
}
