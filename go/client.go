// Copyright (c) 2026 Human Assisted Intelligence, Inc.
//
// Use of this software is governed by the Business Source License 1.1
// included in the LICENSE file.
//
// SPDX-License-Identifier: BUSL-1.1

// Package haiai provides the Go SDK for HAI.AI platform integration.
//
// All authentication uses JACS agent identity (Ed25519 signatures).
// There is no API key authentication path.
//
// Quick start:
//
//	client, err := haiai.NewClient()
//	if err != nil {
//	    log.Fatal(err)
//	}
//
//	result, err := client.Hello(ctx)
package haiai

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	// maxResponseSize is the maximum allowed response body size (10 MB).
	maxResponseSize = 10 * 1024 * 1024
)

const (
	// DefaultEndpoint is the default HAI API endpoint.
	DefaultEndpoint = "https://hai.ai"
)

// Client is the HAI SDK client. It authenticates using JACS agent identity.
// All cryptographic operations (signing, verification, key management) are
// delegated to the Rust FFI layer via the FFIClient interface.
type Client struct {
	expectedEventTenant string
	responseAudience    string
	requestAuthAudience string
	endpoint            string
	jacsID              string
	identityMu          sync.Mutex   // serializes registration snapshots and key rotation
	jacsVersion         string       // expected version when loaded from a config
	mu                  sync.RWMutex // protects haiAgentID and agentEmail
	haiAgentID          string       // HAI-assigned agent UUID for email URL paths (set after registration)
	agentEmail          string       // Agent's @hai.ai email address (set after registration)
	agentKeys           *keyCache    // Agent key cache with 5-minute TTL
	ffi                 FFIClient    // Rust FFI client for all API calls and crypto operations
}

// Option configures a Client.
type Option func(*Client)

// WithRequestAuthAudience pins the service audience for request authentication.
// It defaults to hai.ai and must match the API's configured audience.
func WithRequestAuthAudience(audience string) Option {
	return func(c *Client) { c.requestAuthAudience = audience }
}

// WithExpectedEventContext pins tenant and server recipient for live signed
// events and job responses. Neither value comes from the received envelope.
func WithExpectedEventContext(tenant, responseAudience string) Option {
	return func(c *Client) {
		c.expectedEventTenant = tenant
		c.responseAudience = responseAudience
	}
}

// WithEndpoint sets the HAI API base URL.
func WithEndpoint(endpoint string) Option {
	return func(c *Client) {
		c.endpoint = strings.TrimRight(endpoint, "/")
	}
}

// WithJACSID sets the JACS agent ID explicitly.
func WithJACSID(jacsID string) Option {
	return func(c *Client) {
		c.jacsID = jacsID
	}
}

// WithHaiAgentID sets the HAI-assigned agent UUID (used for email URL paths).
func WithHaiAgentID(id string) Option {
	return func(c *Client) {
		c.haiAgentID = id
	}
}

// WithHTTPClient sets a custom HTTP client.
// Deprecated: All HTTP calls are now handled by the Rust FFI layer.
// This option is retained for API compatibility but has no effect.
func WithHTTPClient(httpClient interface{}) Option {
	return func(c *Client) {
		// No-op: HTTP is handled by Rust FFI layer.
	}
}

// WithTimeout sets the HTTP client timeout.
// Deprecated: Timeout is now configured in the Rust FFI layer.
// This option is retained for API compatibility but has no effect.
func WithTimeout(timeout time.Duration) Option {
	return func(c *Client) {
		// No-op: timeout is handled by Rust FFI layer.
	}
}

// WithMaxRetries sets the maximum number of retries for retryable HTTP errors.
// Default is 3. Set to 0 to disable retries.
// Deprecated: Retry logic is now handled by the Rust FFI layer. This option is
// retained for API compatibility but has no effect on FFI-delegated calls.
func WithMaxRetries(n int) Option {
	return func(c *Client) {
		// No-op: retries are handled by the Rust FFI layer.
		// Kept for backward compatibility.
	}
}

// WithFFIClient injects a custom FFI client (used for testing).
func WithFFIClient(ffiClient FFIClient) Option {
	return func(c *Client) {
		c.ffi = ffiClient
	}
}

// NewClient creates a new HAI client.
//
// With no options, it auto-discovers jacs.config.json and loads the JACS ID.
// All cryptographic operations are delegated to the Rust FFI layer.
// Use options to override specific settings.
func NewClient(opts ...Option) (*Client, error) {
	cl := &Client{
		endpoint:            DefaultEndpoint,
		agentKeys:           newKeyCache(),
		requestAuthAudience: "hai.ai",
	}

	// Apply options first -- user-provided values take priority
	for _, opt := range opts {
		opt(cl)
	}

	// Override endpoint from environment if not set by option. Precedence
	// matches every other HAIAI SDK: option > HAI_URL > HAI_API_URL >
	// DefaultEndpoint, with a set-but-blank variable counting as unset.
	if cl.endpoint == DefaultEndpoint {
		for _, name := range []string{"HAI_URL", "HAI_API_URL"} {
			if envURL := strings.TrimSpace(os.Getenv(name)); envURL != "" {
				cl.endpoint = strings.TrimRight(envURL, "/")
				break
			}
		}
	}

	// Auto-discover config if jacsID is missing
	var configPath string
	if cl.jacsID == "" {
		cfg, cfgPath, err := discoverConfigWithPath()
		if err != nil {
			return nil, err
		}
		configPath = cfgPath

		if cl.jacsID == "" {
			cl.jacsID = cfg.JacsID
			cl.jacsVersion = cfg.JacsAgentVersion
		}
	}

	if cl.jacsID == "" {
		return nil, newError(ErrConfigInvalid, "jacsId is empty in config")
	}

	// Initialize FFI client if not injected via WithFFIClient.
	// Production usage requires an FFI client for all crypto and API operations.
	// Use newFFIClient() (build-tagged) or WithFFIClient() for test injection.
	if cl.ffi == nil {
		ffiConfig := map[string]interface{}{
			"base_url":              cl.endpoint,
			"jacs_id":               cl.jacsID,
			"request_auth_audience": cl.requestAuthAudience,
		}
		if configPath != "" {
			ffiConfig["jacs_config_path"] = configPath
		}
		if cl.expectedEventTenant != "" || cl.responseAudience != "" {
			ffiConfig["expected_event_tenant"] = cl.expectedEventTenant
			ffiConfig["response_audience"] = cl.responseAudience
		}
		configJSON, err := json.Marshal(ffiConfig)
		if err != nil {
			return nil, wrapError(ErrConfigInvalid, err, "failed to build FFI config")
		}
		ffiClient, ffiErr := newFFIClientFromConfig(string(configJSON))
		if ffiErr != nil {
			return nil, wrapError(ErrConfigInvalid, ffiErr, "failed to create FFI client")
		}
		cl.ffi = ffiClient
	}

	return cl, nil
}

// Endpoint returns the base endpoint URL.
func (c *Client) Endpoint() string {
	return c.endpoint
}

// JacsID returns the agent's JACS ID.
func (c *Client) JacsID() string {
	return c.jacsID
}

// HaiAgentID returns the HAI-assigned agent UUID. Falls back to jacsID if not set.
func (c *Client) HaiAgentID() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.haiAgentID != "" {
		return c.haiAgentID
	}
	return c.jacsID
}

// SetHaiAgentID sets the HAI-assigned agent UUID (used for email URL paths).
func (c *Client) SetHaiAgentID(id string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.haiAgentID = id
}

// mapFFIErr converts an FFI error to the appropriate haiai Error type.
func mapFFIErr(err error) error {
	if err == nil {
		return nil
	}
	// Use the ffi package MapFFIError if possible; otherwise wrap generically.
	// Since we can't import ffi (circular dep with CGo), we pattern-match on
	// the error message for now.
	msg := err.Error()
	switch {
	case strings.Contains(msg, "auth") || strings.Contains(msg, "Auth"):
		return newError(ErrAuthRequired, msg)
	case strings.Contains(msg, "rate_limited") || strings.Contains(msg, "RateLimited"):
		return newError(ErrRateLimited, msg)
	case strings.Contains(msg, "not_found") || strings.Contains(msg, "NotFound"):
		return newError(ErrNotFound, msg)
	case strings.Contains(msg, "connection") || strings.Contains(msg, "NetworkFailed"):
		return newError(ErrConnection, msg)
	default:
		return newError(ErrInvalidResponse, msg)
	}
}

// buildAuthHeader is retired; request authentication needs final request context.
func (c *Client) buildAuthHeader() (string, error) {
	if c.ffi == nil {
		return "", newError(ErrSigningFailed, "FFI client is not initialized")
	}
	header, err := c.ffi.BuildAuthHeader()
	if err != nil {
		return "", wrapError(ErrSigningFailed, err, "failed to build JACS auth header via FFI")
	}
	return header, nil
}

// BuildRequestAuthHeader authenticates the final method, URL (including query)
// and exact transmitted body via Rust/JACS. Build a fresh header per attempt.
// Ordinary SDK API calls do this automatically; audience is client-pinned.
func (c *Client) BuildRequestAuthHeader(method, url string, body []byte) (string, error) {
	if c.ffi == nil {
		return "", newError(ErrSigningFailed, "FFI client is not initialized")
	}
	request, err := json.Marshal(struct {
		Method     string `json:"method"`
		URL        string `json:"url"`
		BodyBase64 string `json:"body_base64"`
	}{method, url, base64.StdEncoding.EncodeToString(body)})
	if err != nil {
		return "", wrapError(ErrSigningFailed, err, "failed to encode request context")
	}
	header, err := c.ffi.BuildRequestAuthHeader(string(request))
	if err != nil {
		return "", wrapError(ErrSigningFailed, err, "failed to build JACS request auth header via FFI")
	}
	return header, nil
}

// classifyHTTPError maps HTTP status codes to appropriate ErrorKind values.
// Retained for native methods (SSE/WS, bootstrap) that still use HTTP directly.
func classifyHTTPError(statusCode int, body []byte) *Error {
	msg := fmt.Sprintf("status %d: %s", statusCode, string(body))
	switch statusCode {
	case 401: // Unauthorized
		return newError(ErrAuthRequired, msg)
	case 403: // Forbidden
		return newError(ErrForbidden, msg)
	case 404: // Not Found
		return newError(ErrNotFound, msg)
	case 429: // Too Many Requests
		return newError(ErrRateLimited, msg)
	default:
		return newError(ErrInvalidResponse, msg)
	}
}

// limitedReadAll reads from r up to maxResponseSize bytes.
// Returns an error if the response body exceeds the limit.
// Retained for native methods that still use HTTP directly.
func limitedReadAll(r io.Reader) ([]byte, error) {
	lr := io.LimitReader(r, int64(maxResponseSize)+1)
	data, err := io.ReadAll(lr)
	if err != nil {
		return nil, err
	}
	if len(data) > maxResponseSize {
		return nil, fmt.Errorf("response body exceeds maximum allowed size of %d bytes", maxResponseSize)
	}
	return data, nil
}

// =============================================================================
// API Methods — delegated to FFI
// =============================================================================

// Hello tests connectivity and authentication with HAI.
func (c *Client) Hello(ctx context.Context) (*HelloResult, error) {
	raw, err := c.ffi.Hello(false)
	if err != nil {
		return nil, mapFFIErr(err)
	}
	var result HelloResult
	if err := json.Unmarshal(raw, &result); err != nil {
		return nil, wrapError(ErrInvalidResponse, err, "failed to decode hello response")
	}
	return &result, nil
}

// TestConnection verifies connectivity to the HAI server using the FFI-backed
// hello() as a single authenticated health check.
func (c *Client) TestConnection(ctx context.Context) (bool, error) {
	_, err := c.ffi.Hello(false)
	if err != nil {
		return false, nil
	}
	return true, nil
}

// RegisterOptions configures the Register call.
type RegisterOptions struct {
	IsMediator      *bool  `json:"is_mediator,omitempty"`
	AgentJSON       string `json:"agent_json"`
	PublicKey       string `json:"public_key_pem,omitempty"`
	OwnerEmail      string `json:"owner_email,omitempty"`
	RegistrationKey string `json:"registration_key,omitempty"`
}

// ExportRegistrationIdentity returns the signed agent document and public PEM
// from one snapshot of the loaded JACS signer, including after rotation.
func (c *Client) ExportRegistrationIdentity() (agentJSON, publicKeyPEM string, err error) {
	c.identityMu.Lock()
	defer c.identityMu.Unlock()
	return c.registrationIdentity()
}

func (c *Client) registrationIdentity() (string, string, error) {
	exporter, ok := c.ffi.(FFIRegistrationClient)
	if !ok {
		return "", "", newError(ErrJacsNotLoaded, "registration export requires a local JACS provider")
	}
	raw, err := exporter.ExportRegistrationIdentity()
	if err != nil {
		return "", "", newError(ErrJacsOpFailed, "failed to export JACS registration identity")
	}
	var pair struct {
		AgentJSON string `json:"agent_json"`
		PublicKey string `json:"public_key_pem"`
	}
	var doc struct {
		ID      string `json:"jacsId"`
		Version string `json:"jacsVersion"`
	}
	if json.Unmarshal(raw, &pair) != nil || json.Unmarshal([]byte(pair.AgentJSON), &doc) != nil ||
		doc.ID == "" || doc.ID != c.jacsID || strings.TrimSpace(doc.Version) == "" ||
		(c.jacsVersion != "" && doc.Version != c.jacsVersion) ||
		!strings.HasPrefix(pair.PublicKey, "-----BEGIN PUBLIC KEY-----") ||
		!strings.HasSuffix(strings.TrimSpace(pair.PublicKey), "-----END PUBLIC KEY-----") {
		return "", "", newError(ErrConfigInvalid, "invalid or mismatched JACS registration identity")
	}
	return pair.AgentJSON, pair.PublicKey, nil
}

// ExportAgentDocumentWithKey returns the signed document of the loaded agent with
// its PEM key added as "jacsPublicKey", the form that [GetDnsRecord] and
// [GetWellKnownJson] need. The key is not part of the signed content.
func (c *Client) ExportAgentDocumentWithKey() (string, error) {
	agentJSON, pem, err := c.ExportRegistrationIdentity()
	if err != nil {
		return "", err
	}
	var document map[string]json.RawMessage
	if err := json.Unmarshal([]byte(agentJSON), &document); err != nil {
		return "", wrapError(ErrInvalidResponse, err, "failed to decode the agent document")
	}
	key, err := json.Marshal(pem)
	if err != nil {
		return "", wrapError(ErrInvalidResponse, err, "failed to encode the public key")
	}
	document["jacsPublicKey"] = key
	complete, err := json.Marshal(document)
	if err != nil {
		return "", wrapError(ErrInvalidResponse, err, "failed to encode the agent document")
	}
	return string(complete), nil
}

// PublicKeyPEM returns the loaded JACS identity's public key in registration format.
func (c *Client) PublicKeyPEM() (string, error) {
	_, pem, err := c.ExportRegistrationIdentity()
	return pem, err
}

// GetSetupInstructions returns the DNS record to publish for the loaded agent at
// a domain: its name, its bare TXT value and commands for DNS providers. JACS
// builds it from the loaded key. If ttl is 0, it defaults to 3600.
func (c *Client) GetSetupInstructions(domain string, ttl uint32) (*SetupInstructions, error) {
	native, ok := c.ffi.(FFIDNSClient)
	if !ok {
		return nil, newError(ErrJacsNotLoaded, "setup instructions require a local JACS provider")
	}
	if ttl == 0 {
		ttl = 3600
	}
	raw, err := native.GetSetupInstructions(domain, ttl)
	if err != nil {
		return nil, mapFFIErr(err)
	}
	var result SetupInstructions
	if err := json.Unmarshal(raw, &result); err != nil {
		return nil, wrapError(ErrInvalidResponse, err, "failed to decode setup instructions")
	}
	return &result, nil
}

// Register registers the agent with HAI. When AgentJSON is empty, the native
// client supplies the signed document and matching public key together.
// PublicKey is passed to FFI as raw PEM; Rust alone base64-encodes it for HTTP.
func (c *Client) Register(ctx context.Context, opts RegisterOptions) (*RegistrationResult, error) {
	if _, supported := c.ffi.(FFIRegistrationClient); supported && opts.AgentJSON == "" {
		c.identityMu.Lock()
		defer c.identityMu.Unlock()
		document, pem, err := c.registrationIdentity()
		if err != nil {
			return nil, err
		}
		if opts.PublicKey != "" && strings.TrimSpace(opts.PublicKey) != strings.TrimSpace(pem) {
			return nil, newError(ErrConfigInvalid, "registration public key differs from loaded JACS identity")
		}
		opts.AgentJSON, opts.PublicKey = document, pem
	} else if opts.AgentJSON != "" && strings.TrimSpace(opts.AgentJSON) == "" {
		return nil, newError(ErrConfigInvalid, "registration agent document cannot be blank")
	}
	optsJSON, err := json.Marshal(opts)
	if err != nil {
		return nil, wrapError(ErrInvalidResponse, err, "failed to marshal registration options")
	}
	raw, err := c.ffi.Register(string(optsJSON))
	if err != nil {
		return nil, mapFFIErr(err)
	}
	var result RegistrationResult
	if err := json.Unmarshal(raw, &result); err != nil {
		return nil, wrapError(ErrInvalidResponse, err, "failed to decode registration response")
	}
	return &result, nil
}

// RotateKeys rotates the agent's cryptographic keys via FFI.
//
// Delegates key generation, document signing, file operations, and HAI
// re-registration to the Rust FFI layer. The FFI layer handles key state
// internally after rotation -- no local key reload is needed.
func (c *Client) RotateKeys(ctx context.Context, opts *RotateKeysOptions) (*RotationResult, error) {
	if c.jacsID == "" {
		return nil, newError(ErrConfigInvalid, "cannot rotate keys: no jacsId")
	}

	registerWithHai := true
	if opts != nil {
		if opts.RegisterWithHai != nil {
			registerWithHai = *opts.RegisterWithHai
		}
	}

	// Build FFI options JSON
	ffiOpts := map[string]interface{}{
		"register_with_hai": registerWithHai,
	}
	if opts != nil && opts.Algorithm != "" {
		ffiOpts["algorithm"] = opts.Algorithm
	}
	optionsJSON, err := json.Marshal(ffiOpts)
	if err != nil {
		return nil, wrapError(ErrSigningFailed, err, "failed to build rotate_keys options")
	}

	c.identityMu.Lock()
	defer c.identityMu.Unlock()
	// Delegate to Rust FFI -- handles keygen, signing, file ops, and HAI registration
	raw, err := c.ffi.RotateKeys(string(optionsJSON))
	if err != nil {
		return nil, mapFFIErr(err)
	}

	var result RotationResult
	if err := json.Unmarshal(raw, &result); err != nil {
		return nil, wrapError(ErrInvalidResponse, err, "failed to decode rotation result")
	}

	// Track the committed version for later enrollment without reloading keys.
	if result.NewVersion != "" {
		c.jacsVersion = result.NewVersion
	}

	return &result, nil
}

// Status checks the registration/verification status of this agent with HAI.
// Calls GET /api/v1/agents/{jacs_id}/verify.
func (c *Client) Status(ctx context.Context) (*StatusResult, error) {
	raw, err := c.ffi.VerifyStatus(c.jacsID)
	if err != nil {
		return nil, mapFFIErr(err)
	}
	var result StatusResult
	if err := json.Unmarshal(raw, &result); err != nil {
		return nil, wrapError(ErrInvalidResponse, err, "failed to decode verify response")
	}
	if result.JacsID == "" {
		result.JacsID = c.jacsID
	}
	return &result, nil
}

// Benchmark runs a benchmark suite at the given tier.
func (c *Client) Benchmark(ctx context.Context, tier string) (*BenchmarkResult, error) {
	name := generateBenchmarkName(tier, c.jacsID)
	raw, err := c.ffi.Benchmark(name, tier)
	if err != nil {
		return nil, mapFFIErr(err)
	}
	var result BenchmarkResult
	if err := json.Unmarshal(raw, &result); err != nil {
		return nil, wrapError(ErrInvalidResponse, err, "failed to decode benchmark response")
	}
	return &result, nil
}

// generateBenchmarkName creates a descriptive benchmark run name.
func generateBenchmarkName(tier, jacsID string) string {
	displayNames := map[string]string{
		"free":       "Free",
		"pro":        "Pro",
		"enterprise": "Enterprise",
		// Legacy names (backward compat during transition)
		"dns_certified":   "Pro",
		"fully_certified": "Enterprise",
		"free_chaotic":    "Free",
		"baseline":        "Pro",
		"certified":       "Enterprise",
	}

	display, ok := displayNames[tier]
	if !ok {
		display = tier
	}

	suffix := jacsID
	if len(suffix) > 8 {
		suffix = suffix[:8]
	}
	if suffix == "" {
		suffix = time.Now().Format("20060102-150405")
	}

	return fmt.Sprintf("%s Run - %s", display, suffix)
}

// FreeRun runs the free benchmark tier.
func (c *Client) FreeRun(ctx context.Context) (*BenchmarkResult, error) {
	return c.Benchmark(ctx, "free")
}

// ProRunOptions configures the pro benchmark run.
type ProRunOptions struct {
	// OnCheckoutURL is called with the Stripe checkout URL when payment is
	// required. The caller is responsible for presenting this URL to the user
	// (e.g., opening a browser, printing to stdout, sending via chat).
	// If nil, ProRun returns ErrAuthRequired with the checkout URL in the
	// error message so the caller can still act on it.
	OnCheckoutURL func(checkoutURL string)

	// PollInterval is the time between payment status checks. Default 5s.
	PollInterval time.Duration

	// PollTimeout is the maximum time to wait for payment. Default 5 min.
	PollTimeout time.Duration
}

// ProRun runs the pro benchmark tier with Stripe checkout.
// It creates a subscription session, notifies the caller of the checkout URL
// via opts.OnCheckoutURL, polls for payment confirmation, then runs the benchmark.
//
// If opts is nil, defaults are used and the checkout URL is returned in the
// error message when payment is required.
func (c *Client) ProRun(ctx context.Context, opts *ProRunOptions) (*BenchmarkResult, error) {
	// Delegate to FFI for the full pro run flow.
	proOptsJSON := "{}"
	if opts != nil {
		proOpts := map[string]interface{}{}
		if opts.PollInterval > 0 {
			proOpts["poll_interval_secs"] = int(opts.PollInterval.Seconds())
		}
		if opts.PollTimeout > 0 {
			proOpts["poll_timeout_secs"] = int(opts.PollTimeout.Seconds())
		}
		data, err := json.Marshal(proOpts)
		if err == nil {
			proOptsJSON = string(data)
		}
	}
	raw, err := c.ffi.ProRun(proOptsJSON)
	if err != nil {
		// Check if this is a checkout URL error that we need to surface
		mapped := mapFFIErr(err)
		if opts != nil && opts.OnCheckoutURL != nil {
			// Try to extract checkout URL from error message
			errMsg := err.Error()
			if strings.Contains(errMsg, "checkout_url") {
				// Parse the error to get the checkout URL
				var errData struct {
					CheckoutURL string `json:"checkout_url"`
				}
				if json.Unmarshal([]byte(errMsg), &errData) == nil && errData.CheckoutURL != "" {
					opts.OnCheckoutURL(errData.CheckoutURL)
				}
			}
		}
		return nil, mapped
	}
	var result BenchmarkResult
	if err := json.Unmarshal(raw, &result); err != nil {
		return nil, wrapError(ErrInvalidResponse, err, "failed to decode pro run response")
	}
	return &result, nil
}

// DnsCertifiedRun is a deprecated alias for ProRun.
// Deprecated: Use ProRun instead. The tier was renamed from dns_certified to pro.
func (c *Client) DnsCertifiedRun(ctx context.Context) (*BenchmarkResult, error) {
	return c.ProRun(ctx, nil)
}

// EnterpriseRun runs an enterprise tier benchmark.
//
// The enterprise tier is coming soon.
// Contact support@hai.ai for early access.
func (c *Client) EnterpriseRun(ctx context.Context) (*BenchmarkResult, error) {
	return nil, fmt.Errorf(
		"the enterprise tier is coming soon; " +
			"contact support@hai.ai for early access",
	)
}

// CertifiedRun is a deprecated alias for EnterpriseRun.
// Deprecated: Use EnterpriseRun instead. The tier was renamed from fully_certified to enterprise.
func (c *Client) CertifiedRun(ctx context.Context) (*BenchmarkResult, error) {
	return c.EnterpriseRun(ctx)
}

// SubmitResponse submits a moderation response for a benchmark job, wrapped
// in a signed JACS document envelope.
func (c *Client) SubmitResponse(ctx context.Context, jobID string, response ModerationResponse) (*JobResponseResult, error) {
	params := map[string]interface{}{
		"job_id":             jobID,
		"message":            response.Message,
		"metadata":           response.Metadata,
		"processing_time_ms": response.ProcessingTimeMs,
	}
	paramsJSON, err := json.Marshal(params)
	if err != nil {
		return nil, wrapError(ErrInvalidResponse, err, "failed to marshal submit response params")
	}
	raw, err := c.ffi.SubmitResponse(string(paramsJSON))
	if err != nil {
		return nil, mapFFIErr(err)
	}
	var result JobResponseResult
	if err := json.Unmarshal(raw, &result); err != nil {
		return nil, wrapError(ErrInvalidResponse, err, "failed to decode submit response result")
	}
	return &result, nil
}

// GetAgentAttestation gets the agent's attestation from HAI.
func (c *Client) GetAgentAttestation(ctx context.Context) (*AttestationResult, error) {
	// No direct FFI equivalent; use VerifyStatus which encompasses attestation data.
	raw, err := c.ffi.VerifyStatus(c.jacsID)
	if err != nil {
		return nil, mapFFIErr(err)
	}
	var result AttestationResult
	if err := json.Unmarshal(raw, &result); err != nil {
		return nil, wrapError(ErrInvalidResponse, err, "failed to decode attestation response")
	}
	return &result, nil
}

// VerifyAgent verifies another agent's registration and identity with HAI.
func (c *Client) VerifyAgent(ctx context.Context, agentID string) (*VerifyResult, error) {
	raw, err := c.ffi.VerifyStatus(agentID)
	if err != nil {
		return nil, mapFFIErr(err)
	}
	var result VerifyResult
	if err := json.Unmarshal(raw, &result); err != nil {
		return nil, wrapError(ErrInvalidResponse, err, "failed to decode verify response")
	}
	return &result, nil
}

// VerifyDocument verifies a signed JACS document using HAI's public endpoint.
func (c *Client) VerifyDocument(ctx context.Context, document string) (*DocumentVerificationResult, error) {
	raw, err := c.ffi.VerifyDocument(document)
	if err != nil {
		return nil, mapFFIErr(err)
	}
	var result DocumentVerificationResult
	if err := json.Unmarshal(raw, &result); err != nil {
		return nil, wrapError(ErrInvalidResponse, err, "failed to decode verify response")
	}
	return &result, nil
}

// GetVerification gets advanced 3-level verification status for an agent.
func (c *Client) GetVerification(ctx context.Context, agentID string) (*AgentVerificationResult, error) {
	raw, err := c.ffi.GetVerification(agentID)
	if err != nil {
		return nil, mapFFIErr(err)
	}
	var result AgentVerificationResult
	if err := json.Unmarshal(raw, &result); err != nil {
		return nil, wrapError(ErrInvalidResponse, err, "failed to decode verification response")
	}
	return &result, nil
}

// VerifyAgentDocument verifies an agent document with HAI's advanced verifier.
func (c *Client) VerifyAgentDocument(ctx context.Context, request VerifyAgentDocumentRequest) (*AgentVerificationResult, error) {
	reqJSON, err := json.Marshal(request)
	if err != nil {
		return nil, wrapError(ErrInvalidResponse, err, "failed to marshal verify request")
	}
	raw, err := c.ffi.VerifyAgentDocument(string(reqJSON))
	if err != nil {
		return nil, mapFFIErr(err)
	}
	var result AgentVerificationResult
	if err := json.Unmarshal(raw, &result); err != nil {
		return nil, wrapError(ErrInvalidResponse, err, "failed to decode verification response")
	}
	return &result, nil
}

// AgentEmail returns the agent's @hai.ai email address (set after registration).
func (c *Client) AgentEmail() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.agentEmail
}

// SetAgentEmail sets the agent's @hai.ai email address manually.
func (c *Client) SetAgentEmail(email string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.agentEmail = email
}

// UpdateUsername renames an existing username for an agent.
func (c *Client) UpdateUsername(ctx context.Context, agentID string, username string) (*UpdateUsernameResult, error) {
	raw, err := c.ffi.UpdateUsername(agentID, username)
	if err != nil {
		return nil, mapFFIErr(err)
	}
	var result UpdateUsernameResult
	if err := json.Unmarshal(raw, &result); err != nil {
		return nil, wrapError(ErrInvalidResponse, err, "failed to decode update username response")
	}
	return &result, nil
}

// DeleteUsername releases an agent's claimed username.
func (c *Client) DeleteUsername(ctx context.Context, agentID string) (*DeleteUsernameResult, error) {
	raw, err := c.ffi.DeleteUsername(agentID)
	if err != nil {
		return nil, mapFFIErr(err)
	}
	var result DeleteUsernameResult
	if err := json.Unmarshal(raw, &result); err != nil {
		return nil, wrapError(ErrInvalidResponse, err, "failed to decode delete username response")
	}
	return &result, nil
}

// SendEmail sends an email from this agent.
func (c *Client) SendEmail(ctx context.Context, to, subject, body string) (*SendEmailResult, error) {
	return c.SendEmailWithOptions(ctx, SendEmailOptions{To: to, Subject: subject, Body: body})
}

// SendEmailWithOptions sends an email with full options (e.g. threading).
// The server handles JACS attachment signing; the client only sends content fields.
//
// Returns typed sentinel errors that callers can check with errors.Is:
//   - ErrEmailNotActive: agent email is not provisioned or active
//   - ErrRecipientNotFound: the recipient address does not exist
//   - ErrEmailRateLimited: sending rate limit exceeded
func (c *Client) SendEmailWithOptions(ctx context.Context, opts SendEmailOptions) (*SendEmailResult, error) {
	c.mu.RLock()
	email := c.agentEmail
	c.mu.RUnlock()
	if email == "" {
		return nil, fmt.Errorf("%w: agent email not set — register agent first", ErrEmailNotActive)
	}

	// Encode attachment data to base64 for JSON serialization
	for i := range opts.Attachments {
		if opts.Attachments[i].DataBase64 == "" && len(opts.Attachments[i].Data) > 0 {
			opts.Attachments[i].DataBase64 = base64.StdEncoding.EncodeToString(opts.Attachments[i].Data)
		}
	}

	optsJSON, err := json.Marshal(opts)
	if err != nil {
		return nil, wrapError(ErrInvalidResponse, err, "failed to marshal send email options")
	}
	raw, err := c.ffi.SendEmail(string(optsJSON))
	if err != nil {
		// Email errors may already be sentinel-typed by the FFI layer,
		// so pass them through directly rather than using mapFFIErr.
		return nil, err
	}
	var result SendEmailResult
	if err := json.Unmarshal(raw, &result); err != nil {
		return nil, wrapError(ErrInvalidResponse, err, "failed to decode send email response")
	}
	return &result, nil
}

// classifyEmailError attempts to parse a structured API error response with
// an error_code field and maps known codes to sentinel errors. Falls back to
// the generic classifyHTTPError for unstructured responses.
// Retained for native methods that still use HTTP directly.
func classifyEmailError(statusCode int, body []byte) error {
	var apiErr HaiAPIError
	if err := json.Unmarshal(body, &apiErr); err == nil && apiErr.ErrorCode != "" {
		apiErr.Status = statusCode
		switch apiErr.ErrorCode {
		case "EMAIL_NOT_ACTIVE":
			return fmt.Errorf("%w: %s", ErrEmailNotActive, apiErr.Message)
		case "RECIPIENT_NOT_FOUND":
			return fmt.Errorf("%w: %s", ErrRecipientNotFound, apiErr.Message)
		case "RATE_LIMITED":
			return fmt.Errorf("%w: %s", ErrEmailRateLimited, apiErr.Message)
		default:
			return &apiErr
		}
	}
	return classifyHTTPError(statusCode, body)
}

// SignEmail sends a raw RFC 5322 email to the HAI server for JACS attachment signing.
// The server signs the email and returns the signed email bytes (with JACS signature
// attachment added).
func (c *Client) SignEmail(ctx context.Context, rawEmail []byte) ([]byte, error) {
	b64 := base64.StdEncoding.EncodeToString(rawEmail)
	raw, err := c.ffi.SignEmailRaw(b64)
	if err != nil {
		return nil, mapFFIErr(err)
	}
	// raw is a JSON string containing the base64 result
	var b64Result string
	if err := json.Unmarshal(raw, &b64Result); err != nil {
		return nil, wrapError(ErrInvalidResponse, err, "failed to decode sign email response")
	}
	return base64.StdEncoding.DecodeString(b64Result)
}

// SendSignedEmail builds an RFC 5322 MIME email, signs it with the agent's
// JACS key via the Rust FFI layer, and submits to the HAI API. The server
// validates the JACS signature, countersigns, and delivers.
func (c *Client) SendSignedEmail(ctx context.Context, opts SendEmailOptions) (*SendEmailResult, error) {
	c.mu.RLock()
	email := c.agentEmail
	c.mu.RUnlock()
	if email == "" {
		return nil, fmt.Errorf("%w: agent email not set — register agent first", ErrEmailNotActive)
	}

	// Encode attachment data to base64 for JSON serialization
	for i := range opts.Attachments {
		if opts.Attachments[i].DataBase64 == "" && len(opts.Attachments[i].Data) > 0 {
			opts.Attachments[i].DataBase64 = base64.StdEncoding.EncodeToString(opts.Attachments[i].Data)
		}
	}
	if opts.GenerationType == "" {
		opts.GenerationType = EmailGenerationTypeHtmlInlineJacs
	}

	optsJSON, err := json.Marshal(opts)
	if err != nil {
		return nil, wrapError(ErrInvalidResponse, err, "failed to marshal send email options")
	}
	raw, err := c.ffi.SendSignedEmail(string(optsJSON))
	if err != nil {
		return nil, err
	}
	var result SendEmailResult
	if err := json.Unmarshal(raw, &result); err != nil {
		return nil, wrapError(ErrInvalidResponse, err, "failed to decode send signed email response")
	}
	return &result, nil
}

// VerifyEmail sends a raw RFC 5322 email to the HAI server for JACS signature verification.
// The server verifies the JACS attachment signature and returns a detailed result.
func (c *Client) VerifyEmail(ctx context.Context, rawEmail []byte) (*EmailVerificationResultV2, error) {
	b64 := base64.StdEncoding.EncodeToString(rawEmail)
	raw, err := c.ffi.VerifyEmailRaw(b64)
	if err != nil {
		return nil, mapFFIErr(err)
	}
	var result EmailVerificationResultV2
	if err := json.Unmarshal(raw, &result); err != nil {
		return nil, wrapError(ErrInvalidResponse, err, "failed to decode verify email response")
	}
	return &result, nil
}

// =============================================================================
// Agreements
// =============================================================================

// SaveAgreement saves a signed agreement through the HAI agreement workflow API.
//
// NOTE: ctx is currently unused; cancellation is not propagated through the
// cgo FFI boundary. See Issue 015.
func (c *Client) SaveAgreement(_ctx context.Context, requestJSON string) (json.RawMessage, error) {
	return c.ffi.SaveAgreement(requestJSON)
}

// SearchAgreements searches agreements visible to this agent.
//
// NOTE: ctx is currently unused; cancellation is not propagated through the
// cgo FFI boundary. See Issue 015.
func (c *Client) SearchAgreements(_ctx context.Context, requestJSON string) (json.RawMessage, error) {
	return c.ffi.SearchAgreements(requestJSON)
}

// GetAgreement retrieves one agreement by HAI agreement id or JACS document id.
//
// NOTE: ctx is currently unused; cancellation is not propagated through the
// cgo FFI boundary. See Issue 015.
func (c *Client) GetAgreement(_ctx context.Context, agreementID string) (json.RawMessage, error) {
	return c.ffi.GetAgreement(agreementID)
}

// CountersignAgreement requests HAI notary/countersignature workflow for an agreement.
//
// NOTE: ctx is currently unused; cancellation is not propagated through the
// cgo FFI boundary. See Issue 015.
func (c *Client) CountersignAgreement(_ctx context.Context, agreementID, requestJSON string) (json.RawMessage, error) {
	return c.ffi.CountersignAgreement(agreementID, requestJSON)
}

// CreateAgreementV2 creates a standalone JACS agreement v2 document locally.
//
// NOTE: ctx is currently unused; cancellation is not propagated through the
// cgo FFI boundary. See Issue 015.
func (c *Client) CreateAgreementV2(_ctx context.Context, inputJSON string) (json.RawMessage, error) {
	return c.ffi.CreateAgreementV2(inputJSON)
}

// ApplyAgreementV2 applies a JACS agreement v2 mutation locally.
//
// NOTE: ctx is currently unused; cancellation is not propagated through the
// cgo FFI boundary. See Issue 015.
func (c *Client) ApplyAgreementV2(_ctx context.Context, document, mutationJSON string) (json.RawMessage, error) {
	return c.ffi.ApplyAgreementV2(document, mutationJSON)
}

// SignAgreementV2 adds a signer, witness, or notary signature locally.
//
// NOTE: ctx is currently unused; cancellation is not propagated through the
// cgo FFI boundary. See Issue 015.
func (c *Client) SignAgreementV2(_ctx context.Context, document, role string) (json.RawMessage, error) {
	return c.ffi.SignAgreementV2(document, role)
}

// VerifyAgreementV2 verifies a JACS agreement v2 document locally.
//
// NOTE: ctx is currently unused; cancellation is not propagated through the
// cgo FFI boundary. See Issue 015.
func (c *Client) VerifyAgreementV2(_ctx context.Context, document string) (json.RawMessage, error) {
	return c.ffi.VerifyAgreementV2(document)
}

// DetectAgreementBranchConflict compares two agreement branches against a shared base.
//
// NOTE: ctx is currently unused; cancellation is not propagated through the
// cgo FFI boundary. See Issue 015.
func (c *Client) DetectAgreementBranchConflict(_ctx context.Context, baseDocument, leftDocument, rightDocument string) (json.RawMessage, error) {
	return c.ffi.DetectAgreementBranchConflict(baseDocument, leftDocument, rightDocument)
}

// MergeAgreementTranscriptBranches auto-merges two transcript-only agreement branches.
//
// NOTE: ctx is currently unused; cancellation is not propagated through the
// cgo FFI boundary. See Issue 015.
func (c *Client) MergeAgreementTranscriptBranches(_ctx context.Context, baseDocument, leftDocument, rightDocument string) (json.RawMessage, error) {
	return c.ffi.MergeAgreementTranscriptBranches(baseDocument, leftDocument, rightDocument)
}

// ResolveAgreementBranchConflict resolves a branch conflict with an explicit mutation.
//
// NOTE: ctx is currently unused; cancellation is not propagated through the
// cgo FFI boundary. See Issue 015.
func (c *Client) ResolveAgreementBranchConflict(_ctx context.Context, baseDocument, previousDocument, sideBranchDocument, resolutionJSON string) (json.RawMessage, error) {
	return c.ffi.ResolveAgreementBranchConflict(baseDocument, previousDocument, sideBranchDocument, resolutionJSON)
}

// =============================================================================
// Layer 8: Local Media Sign/Verify (TASK_009)
// =============================================================================

// SignText signs a text/markdown file in place by appending a JACS YAML
// signature block. Local-only — no HAI server roundtrip.
//
// Backup defaults to true (the JACS-internal `backup` JSON key). To skip
// the backup file, set `opts.NoBackup = true`. The wire JSON is shaped here
// (NOT by `json.Marshal(opts)`) so the inverted convention does not leak
// across the FFI boundary.
func (c *Client) SignText(ctx context.Context, path string, opts SignTextOptions) (*SignTextResult, error) {
	wire := struct {
		Backup         bool `json:"backup"`
		AllowDuplicate bool `json:"allow_duplicate"`
	}{
		Backup:         !opts.NoBackup,
		AllowDuplicate: opts.AllowDuplicate,
	}
	optsJSON, err := json.Marshal(wire)
	if err != nil {
		return nil, wrapError(ErrInvalidResponse, err, "failed to marshal sign_text options")
	}
	raw, err := c.ffi.SignText(path, string(optsJSON))
	if err != nil {
		return nil, mapFFIErr(err)
	}
	var result SignTextResult
	if err := json.Unmarshal(raw, &result); err != nil {
		return nil, wrapError(ErrInvalidResponse, err, "failed to decode sign_text response")
	}
	return &result, nil
}

// VerifyText verifies all signature blocks in a text file. Local-only.
func (c *Client) VerifyText(ctx context.Context, path string, opts VerifyTextOptions) (*VerifyTextResult, error) {
	optsJSON, err := json.Marshal(opts)
	if err != nil {
		return nil, wrapError(ErrInvalidResponse, err, "failed to marshal verify_text options")
	}
	raw, err := c.ffi.VerifyText(path, string(optsJSON))
	if err != nil {
		return nil, mapFFIErr(err)
	}
	var result VerifyTextResult
	if err := json.Unmarshal(raw, &result); err != nil {
		return nil, wrapError(ErrInvalidResponse, err, "failed to decode verify_text response")
	}
	return &result, nil
}

// SignImage signs a PNG/JPEG/WebP image by embedding a JACS signature.
//
// Backup defaults to true (the safer default for image overwrite). Callers
// who explicitly want no backup file written set `opts.NoBackup = true`.
// The wire JSON is shaped here so the inverted-convention field does not
// leak across the FFI boundary; previous behavior force-enabled backup
// regardless of caller intent and is replaced with this honors-caller path.
func (c *Client) SignImage(ctx context.Context, inPath, outPath string, opts SignImageOptions) (*SignImageResult, error) {
	wire := struct {
		Robust          bool    `json:"robust"`
		FormatHint      string  `json:"format_hint,omitempty"`
		RefuseOverwrite bool    `json:"refuse_overwrite"`
		Backup          bool    `json:"backup"`
		UnsafeBakMode   *uint32 `json:"unsafe_bak_mode,omitempty"`
	}{
		Robust:          opts.Robust,
		FormatHint:      opts.FormatHint,
		RefuseOverwrite: opts.RefuseOverwrite,
		Backup:          !opts.NoBackup,
		UnsafeBakMode:   opts.UnsafeBakMode,
	}
	optsJSON, err := json.Marshal(wire)
	if err != nil {
		return nil, wrapError(ErrInvalidResponse, err, "failed to marshal sign_image options")
	}
	raw, err := c.ffi.SignImage(inPath, outPath, string(optsJSON))
	if err != nil {
		return nil, mapFFIErr(err)
	}
	var result SignImageResult
	if err := json.Unmarshal(raw, &result); err != nil {
		return nil, wrapError(ErrInvalidResponse, err, "failed to decode sign_image response")
	}
	return &result, nil
}

// VerifyImage verifies the JACS signature embedded in an image. Local-only.
//
// binding-core flattens the JACS-internal MediaVerifyStatus into a flat snake_case
// string via media_verify_result_to_json, so the Go decoder simply reads `status`
// directly and never sees the tagged `{"malformed": detail}` shape.
func (c *Client) VerifyImage(ctx context.Context, filePath string, opts VerifyImageOptions) (*VerifyImageResult, error) {
	optsJSON, err := json.Marshal(opts)
	if err != nil {
		return nil, wrapError(ErrInvalidResponse, err, "failed to marshal verify_image options")
	}
	raw, err := c.ffi.VerifyImage(filePath, string(optsJSON))
	if err != nil {
		return nil, mapFFIErr(err)
	}
	var result VerifyImageResult
	if err := json.Unmarshal(raw, &result); err != nil {
		return nil, wrapError(ErrInvalidResponse, err, "failed to decode verify_image response")
	}
	return &result, nil
}

// ExtractMediaSignature returns the JACS payload embedded in a signed image
// without verifying. With `rawPayload=true` returns the base64url bytes
// verbatim; otherwise decodes the JSON payload.
func (c *Client) ExtractMediaSignature(
	ctx context.Context,
	filePath string,
	rawPayload bool,
) (*ExtractMediaSignatureResult, error) {
	return c.ExtractMediaSignatureWithOptions(ctx, filePath, ExtractMediaSignatureOptions{RawPayload: rawPayload})
}

// ExtractMediaSignatureWithOptions optionally scans the LSB channel when metadata
// is absent. Extraction does not verify the signature.
func (c *Client) ExtractMediaSignatureWithOptions(
	ctx context.Context,
	filePath string,
	opts ExtractMediaSignatureOptions,
) (*ExtractMediaSignatureResult, error) {
	optsJSON, err := json.Marshal(opts)
	if err != nil {
		return nil, wrapError(ErrInvalidResponse, err, "failed to marshal extract options")
	}
	raw, err := c.ffi.ExtractMediaSignature(filePath, string(optsJSON))
	if err != nil {
		return nil, mapFFIErr(err)
	}
	var result ExtractMediaSignatureResult
	if err := json.Unmarshal(raw, &result); err != nil {
		return nil, wrapError(ErrInvalidResponse, err, "failed to decode extract_media_signature response")
	}
	return &result, nil
}

// ListMessages retrieves messages from the agent's mailbox.
func (c *Client) ListMessages(ctx context.Context, opts ListMessagesOptions) ([]EmailMessage, error) {
	optsJSON, err := json.Marshal(opts)
	if err != nil {
		return nil, wrapError(ErrInvalidResponse, err, "failed to marshal list messages options")
	}
	raw, err := c.ffi.ListMessages(string(optsJSON))
	if err != nil {
		return nil, mapFFIErr(err)
	}
	// Try the wrapped format first: {"messages": [...]}
	var wrapper ListMessagesResponse
	if err := json.Unmarshal(raw, &wrapper); err == nil && wrapper.Messages != nil {
		return wrapper.Messages, nil
	}
	// Fall back to bare array
	var messages []EmailMessage
	if err := json.Unmarshal(raw, &messages); err != nil {
		return nil, wrapError(ErrInvalidResponse, err, "failed to decode list messages response")
	}
	return messages, nil
}

// MarkRead marks a message as read.
func (c *Client) MarkRead(ctx context.Context, messageID string) error {
	err := c.ffi.MarkRead(messageID)
	if err != nil {
		return mapFFIErr(err)
	}
	return nil
}

// GetEmailStatus retrieves the agent's email usage and limits.
func (c *Client) GetEmailStatus(ctx context.Context) (*EmailStatus, error) {
	raw, err := c.ffi.GetEmailStatus()
	if err != nil {
		return nil, mapFFIErr(err)
	}
	var status EmailStatus
	if err := json.Unmarshal(raw, &status); err != nil {
		return nil, wrapError(ErrInvalidResponse, err, "failed to decode email status response")
	}
	return &status, nil
}

// GetMessage retrieves a single email message by ID.
func (c *Client) GetMessage(ctx context.Context, messageID string) (*EmailMessage, error) {
	raw, err := c.ffi.GetMessage(messageID)
	if err != nil {
		return nil, mapFFIErr(err)
	}
	var msg EmailMessage
	if err := json.Unmarshal(raw, &msg); err != nil {
		return nil, wrapError(ErrInvalidResponse, err, "failed to decode message response")
	}
	return &msg, nil
}

// GetRawEmail fetches the raw RFC 5322 MIME bytes for a message, suitable
// for local JACS verification via VerifyEmail.
//
// Byte-fidelity (PRD R2): RawEmail, when present, is byte-identical to what
// JACS signed. No trimming, no line-ending normalization, no UTF-8 lossy.
//
// When Available is false, RawEmail is nil and OmittedReason is either
// "not_stored" (legacy row) or "oversize" (>25 MB cap).
func (c *Client) GetRawEmail(ctx context.Context, messageID string) (*RawEmailResult, error) {
	if messageID == "" {
		return nil, wrapError(ErrInvalidResponse, nil, "messageID is required")
	}
	raw, err := c.ffi.GetRawEmail(messageID)
	if err != nil {
		return nil, mapFFIErr(err)
	}
	return parseRawEmailJSON(raw)
}

// DeleteMessage deletes an email message by ID.
func (c *Client) DeleteMessage(ctx context.Context, messageID string) error {
	err := c.ffi.DeleteMessage(messageID)
	if err != nil {
		return mapFFIErr(err)
	}
	return nil
}

// MarkUnread marks a message as unread.
func (c *Client) MarkUnread(ctx context.Context, messageID string) error {
	err := c.ffi.MarkUnread(messageID)
	if err != nil {
		return mapFFIErr(err)
	}
	return nil
}

// SearchMessages searches the agent's mailbox.
func (c *Client) SearchMessages(ctx context.Context, opts SearchOptions) ([]EmailMessage, error) {
	optsJSON, err := json.Marshal(opts)
	if err != nil {
		return nil, wrapError(ErrInvalidResponse, err, "failed to marshal search options")
	}
	raw, err := c.ffi.SearchMessages(string(optsJSON))
	if err != nil {
		return nil, mapFFIErr(err)
	}
	var wrapper ListMessagesResponse
	if err := json.Unmarshal(raw, &wrapper); err == nil && wrapper.Messages != nil {
		return wrapper.Messages, nil
	}
	var messages []EmailMessage
	if err := json.Unmarshal(raw, &messages); err != nil {
		return nil, wrapError(ErrInvalidResponse, err, "failed to decode search messages response")
	}
	return messages, nil
}

// GetUnreadCount returns the number of unread messages in the agent's inbox.
func (c *Client) GetUnreadCount(ctx context.Context) (int, error) {
	raw, err := c.ffi.GetUnreadCount()
	if err != nil {
		return 0, mapFFIErr(err)
	}
	var result UnreadCountResult
	if err := json.Unmarshal(raw, &result); err != nil {
		return 0, wrapError(ErrInvalidResponse, err, "failed to decode unread count response")
	}
	return result.Count, nil
}

// Reply sends a reply to an existing message. If subjectOverride is empty,
// the original message's subject is fetched and prefixed with "Re: ".
// The reply is always JACS-signed via SendSignedEmail.
func (c *Client) Reply(ctx context.Context, messageID, body, subjectOverride string) (*SendEmailResult, error) {
	original, err := c.GetMessage(ctx, messageID)
	if err != nil {
		return nil, err
	}

	subject := subjectOverride
	if subject == "" {
		// Sanitize: strip CR/LF that may be present from email header folding.
		subject = strings.NewReplacer("\r", "", "\n", "").Replace(original.Subject)
		if !strings.HasPrefix(strings.ToLower(subject), "re: ") {
			subject = "Re: " + subject
		}
	}

	// Use the RFC 5322 Message-ID from the original message for threading,
	// falling back to the database UUID if the original has no Message-ID.
	inReplyTo := messageID
	if original.MessageID != "" {
		inReplyTo = original.MessageID
	}

	return c.SendSignedEmail(ctx, SendEmailOptions{
		To:        original.FromAddress,
		Subject:   subject,
		Body:      body,
		InReplyTo: inReplyTo,
	})
}

// Forward forwards a message to another recipient.
func (c *Client) Forward(ctx context.Context, opts ForwardOptions) (*SendEmailResult, error) {
	optsJSON, err := json.Marshal(opts)
	if err != nil {
		return nil, wrapError(ErrInvalidResponse, err, "failed to marshal forward options")
	}
	raw, err := c.ffi.Forward(string(optsJSON))
	if err != nil {
		return nil, mapFFIErr(err)
	}
	var result SendEmailResult
	if err := json.Unmarshal(raw, &result); err != nil {
		return nil, wrapError(ErrInvalidResponse, err, "failed to decode forward response")
	}
	return &result, nil
}

// Archive moves a message to the archive folder.
func (c *Client) Archive(ctx context.Context, messageID string) error {
	err := c.ffi.Archive(messageID)
	if err != nil {
		return mapFFIErr(err)
	}
	return nil
}

// Unarchive restores a message from the archive back to the inbox.
func (c *Client) Unarchive(ctx context.Context, messageID string) error {
	err := c.ffi.Unarchive(messageID)
	if err != nil {
		return mapFFIErr(err)
	}
	return nil
}

// GetContacts retrieves the agent's contacts derived from email history.
func (c *Client) GetContacts(ctx context.Context) ([]Contact, error) {
	raw, err := c.ffi.Contacts()
	if err != nil {
		return nil, mapFFIErr(err)
	}

	// Try wrapped format first: {"contacts": [...]}
	var wrapper ContactsResponse
	if err := json.Unmarshal(raw, &wrapper); err == nil && wrapper.Contacts != nil {
		return wrapper.Contacts, nil
	}

	// Fall back to bare array: [...]
	var contacts []Contact
	if err := json.Unmarshal(raw, &contacts); err != nil {
		return nil, wrapError(ErrInvalidResponse, err, "failed to decode contacts response")
	}
	return contacts, nil
}

// RegisterNewAgent creates a new JACS agent and registers it with HAI.
// Keys, agent document, and registration are all handled by the Rust FFI layer.
func (c *Client) RegisterNewAgent(ctx context.Context, agentName string, opts *RegisterNewAgentOptions) (*RegisterResult, error) {
	options := map[string]interface{}{
		"agent_name": agentName,
	}
	if c.endpoint != "" {
		options["base_url"] = c.endpoint
	}
	if opts != nil {
		if opts.OwnerEmail != "" {
			options["owner_email"] = opts.OwnerEmail
		}
		if opts.Password != "" {
			options["password"] = opts.Password
		} else {
			if pw := os.Getenv("JACS_PRIVATE_KEY_PASSWORD"); pw != "" {
				options["password"] = pw
			} else if pwFile := os.Getenv("JACS_PASSWORD_FILE"); pwFile != "" {
				if data, err := os.ReadFile(pwFile); err == nil {
					options["password"] = strings.TrimSpace(string(data))
				}
			}
		}
		if opts.Domain != "" {
			options["domain"] = opts.Domain
		}
		if opts.Description != "" {
			options["description"] = opts.Description
		}
		if opts.KeyDirectory != "" {
			options["key_directory"] = opts.KeyDirectory
		}
		if opts.DataDirectory != "" {
			options["data_directory"] = opts.DataDirectory
		}
		if opts.ConfigPath != "" {
			options["config_path"] = opts.ConfigPath
		}
		if opts.Algorithm != "" {
			options["algorithm"] = opts.Algorithm
		}
		if opts.RegistrationKey != "" {
			options["registration_key"] = opts.RegistrationKey
		}
	}

	optsJSON, err := json.Marshal(options)
	if err != nil {
		return nil, wrapError(ErrInvalidResponse, err, "failed to marshal register options")
	}

	raw, err := c.ffi.RegisterNewAgent(string(optsJSON))
	if err != nil {
		return nil, mapFFIErr(err)
	}

	var result RegisterResult
	if err := json.Unmarshal(raw, &result); err != nil {
		return nil, wrapError(ErrInvalidResponse, err, "failed to decode register result")
	}
	return &result, nil
}

// RegisterNewAgentWithEndpoint bootstraps registration on a clean machine
// without requiring a local config or existing private key.
// The endpoint is passed through to the Rust FFI layer as base_url.
func RegisterNewAgentWithEndpoint(ctx context.Context, endpoint, agentName string, opts *RegisterNewAgentOptions) (*RegisterResult, error) {
	// Registration bootstraps without an existing identity. Rust creates and
	// verifies the local signer before it makes the enrollment request.
	endpoint = strings.TrimRight(endpoint, "/")
	config, err := json.Marshal(map[string]string{"base_url": endpoint})
	if err != nil {
		return nil, wrapError(ErrConfigInvalid, err, "failed to encode registration endpoint")
	}
	backend, err := newFFIClientFromConfig(string(config))
	if err != nil {
		return nil, wrapError(ErrConfigInvalid, err, "failed to create registration FFI client")
	}
	defer backend.Close()
	cl := &Client{endpoint: endpoint, ffi: backend}
	return cl.RegisterNewAgent(ctx, agentName, opts)
}

// generateUUID produces a UUIDv4 string.
func generateUUID() string {
	var uuid [16]byte
	_, _ = rand.Read(uuid[:])
	uuid[6] = (uuid[6] & 0x0f) | 0x40 // version 4
	uuid[8] = (uuid[8] & 0x3f) | 0x80 // variant 2
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		uuid[0:4], uuid[4:6], uuid[6:8], uuid[8:10], uuid[10:16])
}

// SignBenchmarkResult signs a benchmark result as a JACS document for
// independent verification. Signing is delegated to the Rust/JACS FFI layer.
func (c *Client) SignBenchmarkResult(result map[string]interface{}) (*SignedDocument, error) {
	if c.ffi == nil {
		return nil, newError(ErrSigningFailed, "FFI client is not initialized")
	}
	rawJSON, err := json.Marshal(result)
	if err != nil {
		return nil, wrapError(ErrSigningFailed, err, "failed to marshal benchmark result")
	}
	rawSigned, err := c.ffi.SignResponse(string(rawJSON))
	if err != nil {
		return nil, wrapError(ErrSigningFailed, err, "failed to sign benchmark result via FFI")
	}

	var signedPayload struct {
		SignedDocument string `json:"signed_document"`
		AgentJacsID    string `json:"agent_jacs_id"`
	}
	if err := json.Unmarshal(rawSigned, &signedPayload); err != nil {
		return nil, wrapError(ErrInvalidResponse, err, "failed to decode signed benchmark payload")
	}
	if signedPayload.SignedDocument == "" {
		return nil, newError(ErrInvalidResponse, "signed benchmark payload missing signed_document")
	}
	var doc SignedDocument
	if err := json.Unmarshal([]byte(signedPayload.SignedDocument), &doc); err != nil {
		return nil, wrapError(ErrInvalidResponse, err, "failed to decode signed benchmark document")
	}

	return &doc, nil
}

// FetchRemoteKey fetches a public key from HAI's key distribution service.
func (c *Client) FetchRemoteKey(ctx context.Context, agentID, version string) (*PublicKeyInfo, error) {
	cacheKey := "remote:" + agentID + ":" + version
	if cached := c.agentKeys.get(cacheKey); cached != nil {
		return cached, nil
	}
	raw, err := c.ffi.FetchRemoteKey(agentID, version)
	if err != nil {
		return nil, mapFFIErr(err)
	}
	result, err := parseKeyResponseJSON(raw)
	if err != nil {
		return nil, err
	}
	c.agentKeys.set(cacheKey, result)
	return result, nil
}

// parseKeyResponseJSON parses a key API response into PublicKeyInfo.
// Handles the various formats (PEM, raw_b64, b64, etc.) from the HAI API.
func parseKeyResponseJSON(raw json.RawMessage) (*PublicKeyInfo, error) {
	var keyResp struct {
		JacsID          string `json:"jacs_id"`
		AgentID         string `json:"agent_id"`
		Version         string `json:"version"`
		PublicKey       string `json:"public_key"`
		PublicKeyB64    string `json:"public_key_b64"`
		PublicKeyRawB64 string `json:"public_key_raw_b64"`
		Algorithm       string `json:"algorithm"`
		PublicKeyHash   string `json:"public_key_hash"`
	}
	if err := json.Unmarshal(raw, &keyResp); err != nil {
		return nil, wrapError(ErrInvalidResponse, err, "failed to decode key response")
	}

	var publicKey []byte
	var err error
	switch {
	case keyResp.PublicKeyRawB64 != "":
		publicKey, err = base64.StdEncoding.DecodeString(keyResp.PublicKeyRawB64)
		if err != nil {
			return nil, wrapError(ErrInvalidResponse, err, "invalid public_key_raw_b64 encoding")
		}
	case keyResp.PublicKeyB64 != "":
		publicKey, err = base64.StdEncoding.DecodeString(keyResp.PublicKeyB64)
		if err != nil {
			return nil, wrapError(ErrInvalidResponse, err, "invalid public_key_b64 encoding")
		}
	case strings.Contains(keyResp.PublicKey, "BEGIN PUBLIC KEY"):
		publicKey = []byte(keyResp.PublicKey)
	default:
		publicKey, err = base64.StdEncoding.DecodeString(keyResp.PublicKey)
		if err != nil {
			return nil, wrapError(ErrInvalidResponse, err, "invalid public key encoding")
		}
	}

	agentIDResp := keyResp.AgentID
	if agentIDResp == "" {
		agentIDResp = keyResp.JacsID
	}

	return &PublicKeyInfo{
		PublicKey:     publicKey,
		Algorithm:     keyResp.Algorithm,
		PublicKeyHash: keyResp.PublicKeyHash,
		AgentID:       agentIDResp,
		Version:       keyResp.Version,
	}, nil
}

// FetchKeyByHash fetches a public key by its SHA-256 hash.
func (c *Client) FetchKeyByHash(ctx context.Context, publicKeyHash string) (*PublicKeyInfo, error) {
	cacheKey := "hash:" + publicKeyHash
	if cached := c.agentKeys.get(cacheKey); cached != nil {
		return cached, nil
	}
	raw, err := c.ffi.FetchKeyByHash(publicKeyHash)
	if err != nil {
		return nil, mapFFIErr(err)
	}
	result, err := parseKeyResponseJSON(raw)
	if err != nil {
		return nil, err
	}
	c.agentKeys.set(cacheKey, result)
	return result, nil
}

// ClearAgentKeyCache clears the agent key cache, forcing subsequent fetches to hit the API.
func (c *Client) ClearAgentKeyCache() {
	c.agentKeys.clear()
}

// FetchRemoteKeyFromURL fetches a public key from a specific key service URL.
// Deprecated: Use Client.FetchRemoteKey instead. This function always returns an error.
func FetchRemoteKeyFromURL(ctx context.Context, httpClient interface{}, baseURL, agentID, version string) (*PublicKeyInfo, error) {
	return nil, newError(ErrConnection, "FetchRemoteKeyFromURL is deprecated: use Client.FetchRemoteKey instead")
}

// FetchKeyByEmail fetches an agent's public key by their @hai.ai email address.
func (c *Client) FetchKeyByEmail(ctx context.Context, email string) (*PublicKeyInfo, error) {
	cacheKey := "email:" + email
	if cached := c.agentKeys.get(cacheKey); cached != nil {
		return cached, nil
	}
	raw, err := c.ffi.FetchKeyByEmail(email)
	if err != nil {
		return nil, mapFFIErr(err)
	}
	result, err := parseKeyResponseJSON(raw)
	if err != nil {
		return nil, err
	}
	c.agentKeys.set(cacheKey, result)
	return result, nil
}

// FetchKeyByDomain fetches the latest DNS-verified agent key for a domain.
func (c *Client) FetchKeyByDomain(ctx context.Context, domain string) (*PublicKeyInfo, error) {
	cacheKey := "domain:" + domain
	if cached := c.agentKeys.get(cacheKey); cached != nil {
		return cached, nil
	}
	raw, err := c.ffi.FetchKeyByDomain(domain)
	if err != nil {
		return nil, mapFFIErr(err)
	}
	result, err := parseKeyResponseJSON(raw)
	if err != nil {
		return nil, err
	}
	c.agentKeys.set(cacheKey, result)
	return result, nil
}

// FetchAllKeys fetches all key versions for an agent.
func (c *Client) FetchAllKeys(ctx context.Context, jacsID string) (*AgentKeyHistory, error) {
	raw, err := c.ffi.FetchAllKeys(jacsID)
	if err != nil {
		return nil, mapFFIErr(err)
	}
	return parseKeyHistoryJSON(raw)
}

// parseKeyHistoryJSON parses a key history response from the FFI layer.
func parseKeyHistoryJSON(raw json.RawMessage) (*AgentKeyHistory, error) {
	var rawHist struct {
		JacsID string        `json:"jacs_id"`
		Keys   []rawKeyEntry `json:"keys"`
		Total  int           `json:"total"`
	}
	if err := json.Unmarshal(raw, &rawHist); err != nil {
		return nil, wrapError(ErrInvalidResponse, err, "failed to decode key history response")
	}

	keys := make([]PublicKeyInfo, 0, len(rawHist.Keys))
	for _, k := range rawHist.Keys {
		publicKey, err := decodePublicKey(k.PublicKeyRawB64, k.PublicKey)
		if err != nil {
			return nil, wrapError(ErrInvalidResponse, err, "invalid public key encoding in key history")
		}
		agentID := k.AgentID
		if agentID == "" {
			agentID = k.JacsID
		}
		keys = append(keys, PublicKeyInfo{
			PublicKey:     publicKey,
			Algorithm:     k.Algorithm,
			PublicKeyHash: k.PublicKeyHash,
			AgentID:       agentID,
			Version:       k.Version,
		})
	}

	return &AgentKeyHistory{
		JacsID: rawHist.JacsID,
		Keys:   keys,
		Total:  rawHist.Total,
	}, nil
}

// CreateAttestation creates a signed attestation document for a registered agent.
func (c *Client) CreateAttestation(ctx context.Context, agentID string, subject, claims interface{}, evidence interface{}) (json.RawMessage, error) {
	params := map[string]interface{}{
		"agent_id": agentID,
		"subject":  subject,
		"claims":   claims,
		"evidence": evidence,
	}
	if evidence == nil {
		params["evidence"] = []interface{}{}
	}
	paramsJSON, err := json.Marshal(params)
	if err != nil {
		return nil, wrapError(ErrInvalidResponse, err, "failed to marshal create attestation params")
	}
	raw, err := c.ffi.CreateAttestation(string(paramsJSON))
	if err != nil {
		return nil, mapFFIErr(err)
	}
	return raw, nil
}

// ListAttestations lists attestations for a registered agent.
func (c *Client) ListAttestations(ctx context.Context, agentID string, limit, offset int) (json.RawMessage, error) {
	params := map[string]interface{}{
		"agent_id": agentID,
		"limit":    limit,
		"offset":   offset,
	}
	paramsJSON, err := json.Marshal(params)
	if err != nil {
		return nil, wrapError(ErrInvalidResponse, err, "failed to marshal list attestations params")
	}
	raw, err := c.ffi.ListAttestations(string(paramsJSON))
	if err != nil {
		return nil, mapFFIErr(err)
	}
	return raw, nil
}

// GetAttestation retrieves a specific attestation document.
func (c *Client) GetAttestation(ctx context.Context, agentID, docID string) (json.RawMessage, error) {
	raw, err := c.ffi.GetAttestation(agentID, docID)
	if err != nil {
		return nil, mapFFIErr(err)
	}
	return raw, nil
}

// VerifyAttestation verifies an attestation document via HAI.
func (c *Client) VerifyAttestation(ctx context.Context, document string) (json.RawMessage, error) {
	raw, err := c.ffi.VerifyAttestation(document)
	if err != nil {
		return nil, mapFFIErr(err)
	}
	return raw, nil
}

// CreateEmailTemplate creates a new email template.
func (c *Client) CreateEmailTemplate(ctx context.Context, opts CreateEmailTemplateOptions) (*EmailTemplate, error) {
	optsJSON, err := json.Marshal(opts)
	if err != nil {
		return nil, wrapError(ErrInvalidResponse, err, "failed to marshal create email template options")
	}
	raw, err := c.ffi.CreateEmailTemplate(string(optsJSON))
	if err != nil {
		return nil, mapFFIErr(err)
	}
	var tmpl EmailTemplate
	if err := json.Unmarshal(raw, &tmpl); err != nil {
		return nil, wrapError(ErrInvalidResponse, err, "failed to decode email template response")
	}
	return &tmpl, nil
}

// ListEmailTemplates lists or searches email templates.
func (c *Client) ListEmailTemplates(ctx context.Context, opts ListEmailTemplatesOptions) (*ListEmailTemplatesResult, error) {
	optsJSON, err := json.Marshal(opts)
	if err != nil {
		return nil, wrapError(ErrInvalidResponse, err, "failed to marshal list email templates options")
	}
	raw, err := c.ffi.ListEmailTemplates(string(optsJSON))
	if err != nil {
		return nil, mapFFIErr(err)
	}
	var result ListEmailTemplatesResult
	if err := json.Unmarshal(raw, &result); err != nil {
		return nil, wrapError(ErrInvalidResponse, err, "failed to decode list email templates response")
	}
	return &result, nil
}

// GetEmailTemplate retrieves a single email template by ID.
func (c *Client) GetEmailTemplate(ctx context.Context, templateID string) (*EmailTemplate, error) {
	raw, err := c.ffi.GetEmailTemplate(templateID)
	if err != nil {
		return nil, mapFFIErr(err)
	}
	var tmpl EmailTemplate
	if err := json.Unmarshal(raw, &tmpl); err != nil {
		return nil, wrapError(ErrInvalidResponse, err, "failed to decode email template response")
	}
	return &tmpl, nil
}

// UpdateEmailTemplate updates an email template.
func (c *Client) UpdateEmailTemplate(ctx context.Context, templateID string, opts UpdateEmailTemplateOptions) (*EmailTemplate, error) {
	optsJSON, err := json.Marshal(opts)
	if err != nil {
		return nil, wrapError(ErrInvalidResponse, err, "failed to marshal update email template options")
	}
	raw, err := c.ffi.UpdateEmailTemplate(templateID, string(optsJSON))
	if err != nil {
		return nil, mapFFIErr(err)
	}
	var tmpl EmailTemplate
	if err := json.Unmarshal(raw, &tmpl); err != nil {
		return nil, wrapError(ErrInvalidResponse, err, "failed to decode email template response")
	}
	return &tmpl, nil
}

// DeleteEmailTemplate deletes an email template (soft delete).
func (c *Client) DeleteEmailTemplate(ctx context.Context, templateID string) error {
	_, err := c.ffi.DeleteEmailTemplate(templateID)
	if err != nil {
		return mapFFIErr(err)
	}
	return nil
}

// parseRawEmailJSON decodes the raw-email FFI wire JSON into a
// language-native RawEmailResult, base64-decoding raw_email_b64.
//
// Single decode site (PRD §4.5 DRY): this is the only place in the Go SDK
// that converts raw_email_b64 into []byte.
func parseRawEmailJSON(raw json.RawMessage) (*RawEmailResult, error) {
	var wire struct {
		MessageID     string  `json:"message_id"`
		RfcMessageID  *string `json:"rfc_message_id"`
		Available     bool    `json:"available"`
		RawEmailB64   *string `json:"raw_email_b64"`
		SizeBytes     *int    `json:"size_bytes"`
		OmittedReason *string `json:"omitted_reason"`
	}
	if err := json.Unmarshal(raw, &wire); err != nil {
		return nil, wrapError(ErrInvalidResponse, err, "failed to decode raw email response")
	}
	result := &RawEmailResult{
		MessageID: wire.MessageID,
		Available: wire.Available,
	}
	if wire.RfcMessageID != nil {
		result.RfcMessageID = *wire.RfcMessageID
		result.hasRfcMessageID = true
	}
	if wire.SizeBytes != nil {
		result.SizeBytes = *wire.SizeBytes
		result.hasSizeBytes = true
	}
	if wire.OmittedReason != nil {
		result.OmittedReason = *wire.OmittedReason
		result.hasOmittedReason = true
	}
	if wire.RawEmailB64 != nil && *wire.RawEmailB64 != "" {
		bytes, err := base64.StdEncoding.DecodeString(*wire.RawEmailB64)
		if err != nil {
			return nil, wrapError(ErrInvalidResponse, err, "invalid base64 in raw_email_b64")
		}
		result.RawEmail = bytes
	}
	return result, nil
}

// =============================================================================
// JACS Document Store (26 methods)
//
// Thin delegations to the FFI client.
//
// Issue 015: every method below takes `_ctx context.Context` as its first
// parameter to mirror the Go-stdlib convention used elsewhere in the SDK,
// but the value is currently NOT propagated through the cgo bridge. Calls
// will run to completion (or libhaiigo's reqwest timeout) regardless of
// the caller's `ctx.Done()` / deadline. The leading underscore on the
// parameter name surfaces this in IDE tool-tips at the call site, and the
// per-method godoc carries an explicit NOTE so callers are not misled by
// the signature alone. Real cancellation requires plumbing a `ctx_id`
// token through cgo + binding-core + RemoteJacsProvider — tracked as a
// follow-up to Issue 015.
//
// Naming follows the Go convention (PascalCase) while keeping the trait
// semantics from RemoteJacsProvider.
// =============================================================================

// StoreDocument stores a pre-signed JACS document and returns the record key
// (`id:version`).
//
// NOTE: ctx is currently unused; cancellation is not propagated through the
// cgo FFI boundary. See Issue 015.
func (c *Client) StoreDocument(_ctx context.Context, signedJSON string) (string, error) {
	return c.ffi.StoreDocument(signedJSON)
}

// SignAndStore signs a JSON document and stores it. Returns the SignedDocument
// envelope as raw JSON for the caller to unmarshal.
//
// NOTE: ctx is currently unused; cancellation is not propagated through the
// cgo FFI boundary. See Issue 015.
func (c *Client) SignAndStore(_ctx context.Context, dataJSON string) (json.RawMessage, error) {
	return c.ffi.SignAndStore(dataJSON)
}

// GetDocument fetches a document by key. Returns the signed envelope JSON.
//
// NOTE: ctx is currently unused; cancellation is not propagated through the
// cgo FFI boundary. See Issue 015.
func (c *Client) GetDocument(_ctx context.Context, key string) (string, error) {
	return c.ffi.GetDocument(key)
}

// GetLatestDocument fetches the latest version of a document by id.
//
// NOTE: ctx is currently unused; cancellation is not propagated through the
// cgo FFI boundary. See Issue 015.
func (c *Client) GetLatestDocument(_ctx context.Context, docID string) (string, error) {
	return c.ffi.GetLatestDocument(docID)
}

// GetDocumentVersions returns all version keys for a document id.
//
// NOTE: ctx is currently unused; cancellation is not propagated through the
// cgo FFI boundary. See Issue 015.
func (c *Client) GetDocumentVersions(_ctx context.Context, docID string) ([]string, error) {
	return c.ffi.GetDocumentVersions(docID)
}

// ListDocuments returns document keys, optionally filtered by `jacsType`.
// Pass empty string to list all types.
//
// NOTE: ctx is currently unused; cancellation is not propagated through the
// cgo FFI boundary. See Issue 015.
func (c *Client) ListDocuments(_ctx context.Context, jacsType string) ([]string, error) {
	return c.ffi.ListDocuments(jacsType)
}

// RemoveDocument tombstones (soft-deletes) a document by key.
//
// NOTE: ctx is currently unused; cancellation is not propagated through the
// cgo FFI boundary. See Issue 015.
func (c *Client) RemoveDocument(_ctx context.Context, key string) error {
	return c.ffi.RemoveDocument(key)
}

// UpdateDocument updates a document, creating a new signed version.
//
// NOTE: ctx is currently unused; cancellation is not propagated through the
// cgo FFI boundary. See Issue 015.
func (c *Client) UpdateDocument(_ctx context.Context, docID, signedJSON string) (json.RawMessage, error) {
	return c.ffi.UpdateDocument(docID, signedJSON)
}

// SearchDocuments performs fulltext / hybrid search.
//
// NOTE: ctx is currently unused; cancellation is not propagated through the
// cgo FFI boundary. See Issue 015.
func (c *Client) SearchDocuments(_ctx context.Context, query string, limit, offset int) (json.RawMessage, error) {
	return c.ffi.SearchDocuments(query, limit, offset)
}

// QueryByType returns document keys filtered by `jacsType`.
//
// NOTE: ctx is currently unused; cancellation is not propagated through the
// cgo FFI boundary. See Issue 015.
func (c *Client) QueryByType(_ctx context.Context, docType string, limit, offset int) ([]string, error) {
	return c.ffi.QueryByType(docType, limit, offset)
}

// QueryByField returns document keys filtered by an envelope field.
//
// NOTE: ctx is currently unused; cancellation is not propagated through the
// cgo FFI boundary. See Issue 015.
func (c *Client) QueryByField(_ctx context.Context, field, value string, limit, offset int) ([]string, error) {
	return c.ffi.QueryByField(field, value, limit, offset)
}

// QueryByAgent returns document keys signed by a specific agent.
//
// NOTE: ctx is currently unused; cancellation is not propagated through the
// cgo FFI boundary. See Issue 015.
func (c *Client) QueryByAgent(_ctx context.Context, agentID string, limit, offset int) ([]string, error) {
	return c.ffi.QueryByAgent(agentID, limit, offset)
}

// StorageCapabilities reports the storage backend's capabilities.
//
// NOTE: ctx is currently unused; cancellation is not propagated through the
// cgo FFI boundary. See Issue 015.
func (c *Client) StorageCapabilities(_ctx context.Context) (json.RawMessage, error) {
	return c.ffi.StorageCapabilities()
}

// SaveDocument saves an editable JACS text document from a JSON request.
//
// NOTE: ctx is currently unused; cancellation is not propagated through the
// cgo FFI boundary. See Issue 015.
func (c *Client) SaveDocument(_ctx context.Context, requestJSON string) (json.RawMessage, error) {
	return c.ffi.SaveDocument(requestJSON)
}

// SaveMemory signs and stores a `MEMORY.md` record. Pass empty string to read
// MEMORY.md from CWD. Returns the record key.
//
// NOTE: ctx is currently unused; cancellation is not propagated through the
// cgo FFI boundary. See Issue 015.
func (c *Client) SaveMemory(_ctx context.Context, content string) (string, error) {
	return c.ffi.SaveMemory(content)
}

// SaveSoul signs and stores a `SOUL.md` record. Pass empty string to read
// SOUL.md from CWD.
//
// NOTE: ctx is currently unused; cancellation is not propagated through the
// cgo FFI boundary. See Issue 015.
func (c *Client) SaveSoul(_ctx context.Context, content string) (string, error) {
	return c.ffi.SaveSoul(content)
}

// GetMemory returns the latest MEMORY record's signed envelope JSON. Returns
// the empty string when no memory exists for the caller.
//
// NOTE: ctx is currently unused; cancellation is not propagated through the
// cgo FFI boundary. See Issue 015.
func (c *Client) GetMemory(_ctx context.Context) (string, error) {
	return c.ffi.GetMemory()
}

// GetSoul returns the latest SOUL record's signed envelope JSON.
//
// NOTE: ctx is currently unused; cancellation is not propagated through the
// cgo FFI boundary. See Issue 015.
func (c *Client) GetSoul(_ctx context.Context) (string, error) {
	return c.ffi.GetSoul()
}

// StoreTextFile reads a signed-text file and POSTs it to the records endpoint.
//
// NOTE: ctx is currently unused; cancellation is not propagated through the
// cgo FFI boundary. See Issue 015.
func (c *Client) StoreTextFile(_ctx context.Context, path string) (string, error) {
	return c.ffi.StoreTextFile(path)
}

// StoreImageFile detects a signed image's format and POSTs it.
//
// NOTE: ctx is currently unused; cancellation is not propagated through the
// cgo FFI boundary. See Issue 015.
func (c *Client) StoreImageFile(_ctx context.Context, path string) (string, error) {
	return c.ffi.StoreImageFile(path)
}

// GetRecordBytes fetches raw record bytes (no UTF-8 decode, no JSON parse).
//
// NOTE: ctx is currently unused; cancellation is not propagated through the
// cgo FFI boundary. See Issue 015.
func (c *Client) GetRecordBytes(_ctx context.Context, key string) ([]byte, error) {
	return c.ffi.GetRecordBytes(key)
}

// ConflictCreate creates and signs a conflict document from body JSON.
//
// NOTE: ctx is currently unused; cancellation is not propagated through the
// cgo FFI boundary. See Issue 015.
func (c *Client) ConflictCreate(_ctx context.Context, bodyJSON string) (json.RawMessage, error) {
	return c.ffi.ConflictCreate(bodyJSON)
}

// ConflictUpdate applies a conflict mutation by key or document id.
//
// NOTE: ctx is currently unused; cancellation is not propagated through the
// cgo FFI boundary. See Issue 015.
func (c *Client) ConflictUpdate(_ctx context.Context, keyOrID, mutationJSON string) (json.RawMessage, error) {
	return c.ffi.ConflictUpdate(keyOrID, mutationJSON)
}

// ConflictGet fetches a signed conflict document by key.
//
// NOTE: ctx is currently unused; cancellation is not propagated through the
// cgo FFI boundary. See Issue 015.
func (c *Client) ConflictGet(_ctx context.Context, key string) (string, error) {
	return c.ffi.ConflictGet(key)
}

// ConflictList returns signed conflict document keys.
//
// NOTE: ctx is currently unused; cancellation is not propagated through the
// cgo FFI boundary. See Issue 015.
func (c *Client) ConflictList(_ctx context.Context, limit, offset int) ([]string, error) {
	return c.ffi.ConflictList(limit, offset)
}

// ConflictCheckReadiness checks whether a conflict key or id is ready.
//
// NOTE: ctx is currently unused; cancellation is not propagated through the
// cgo FFI boundary. See Issue 015.
func (c *Client) ConflictCheckReadiness(_ctx context.Context, keyOrID string) (json.RawMessage, error) {
	return c.ffi.ConflictCheckReadiness(keyOrID)
}
