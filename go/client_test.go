package haiai

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestListMessagesEncodesQuery(t *testing.T) {
	direction := "inbound"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/agents/test-agent-id/email/messages" {
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
		if r.URL.Query().Get("limit") != "25" || r.URL.Query().Get("offset") != "5" {
			t.Fatalf("unexpected pagination query: %s", r.URL.RawQuery)
		}
		if got := r.URL.Query().Get("direction"); got != direction {
			t.Fatalf("direction query not preserved; got %q", got)
		}
		if strings.Contains(r.URL.RawQuery, " ") {
			t.Fatalf("raw query should be URL-encoded, got %q", r.URL.RawQuery)
		}

		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"messages":[{"id":"m1"}],"total":1,"unread":0}`))
	}))
	defer srv.Close()

	cl, _ := newTestClient(t, srv.URL)
	_, err := cl.ListMessages(context.Background(), ListMessagesOptions{
		Limit:     25,
		Offset:    5,
		Direction: direction,
	})
	if err != nil {
		t.Fatalf("ListMessages: %v", err)
	}
}

func TestMarkReadEscapesPathSegments(t *testing.T) {
	messageID := "msg/abc+1"
	var requestURI string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestURI = r.RequestURI
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	cl, _ := newTestClient(t, srv.URL)
	if err := cl.MarkRead(context.Background(), messageID); err != nil {
		t.Fatalf("MarkRead: %v", err)
	}
	if !strings.Contains(requestURI, "msg%2Fabc+1") && !strings.Contains(requestURI, "msg%2Fabc%2B1") {
		t.Fatalf("message id should be escaped in request URI, got %q", requestURI)
	}
}

func TestRegisterNewAgentDelegatesToFFI(t *testing.T) {
	// The mock FFI's RegisterNewAgent posts to /api/v1/agents/register
	// on the httptest server, which returns a canned response matching
	// the merged CreateAgentResult + RegistrationResult FFI format.
	var gotBody map[string]interface{}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/agents/register" {
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
		// No auth header expected for bootstrap registration
		if auth := r.Header.Get("Authorization"); auth != "" {
			t.Fatalf("expected no Authorization header, got %q", auth)
		}

		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatalf("failed to read body: %v", err)
		}
		if err := json.Unmarshal(body, &gotBody); err != nil {
			t.Fatalf("failed to decode body: %v", err)
		}

		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"agent_id":"agent-123",
			"jacs_id":"jacs-123",
			"name":"test-agent",
			"success":true,
			"dns_verified":false,
			"public_key_path":"/tmp/keys/pub.pem",
			"private_key_path":"/tmp/keys/priv.pem",
			"config_path":"/tmp/jacs.config.json",
			"version":"1.0.0",
			"algorithm":"ed25519",
			"dns_record":"_v1.agent.jacs.agent.example. 3600 IN TXT \"v=jacs; ...\"",
			"dns_owner":"_v1.agent.jacs.agent.example.",
			"dns_record_value":"v=jacs; ...",
			"registrations":[]
		}`))
	}))
	defer srv.Close()

	cl, _ := newTestClient(t, srv.URL)
	result, err := cl.RegisterNewAgent(context.Background(), "test-agent", &RegisterNewAgentOptions{
		OwnerEmail:  "owner@hai.ai",
		Domain:      "agent.example",
		Description: "Agent description",
		Password:    "test-password",
		Quiet:       true,
	})
	if err != nil {
		t.Fatalf("RegisterNewAgent: %v", err)
	}

	if result.AgentID != "agent-123" {
		t.Fatalf("expected agent_id=agent-123, got %q", result.AgentID)
	}
	if result.JacsID != "jacs-123" {
		t.Fatalf("expected jacs_id=jacs-123, got %q", result.JacsID)
	}
	if !result.Success {
		t.Fatal("expected success=true")
	}
	if result.PublicKeyPath != "/tmp/keys/pub.pem" {
		t.Fatalf("expected public_key_path, got %q", result.PublicKeyPath)
	}
	if result.PrivateKeyPath != "/tmp/keys/priv.pem" {
		t.Fatalf("expected private_key_path, got %q", result.PrivateKeyPath)
	}
	if result.DNSOwner != "_v1.agent.jacs.agent.example." || result.DNSRecordValue != "v=jacs; ..." {
		t.Fatalf("expected the DNS name and value, got %q and %q", result.DNSOwner, result.DNSRecordValue)
	}
}

func TestUpdateUsernameEscapesAgentID(t *testing.T) {
	agentID := "agent/with/slashes"
	var requestURI string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestURI = r.RequestURI
		if r.Method != http.MethodPut {
			t.Fatalf("unexpected method: %s", r.Method)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"username":"new","email":"new@hai.ai","previous_username":"old"}`))
	}))
	defer srv.Close()

	cl, _ := newTestClient(t, srv.URL)
	result, err := cl.UpdateUsername(context.Background(), agentID, "new")
	if err != nil {
		t.Fatalf("UpdateUsername: %v", err)
	}
	if result.Username != "new" || result.PreviousUsername != "old" {
		t.Fatalf("unexpected result: %#v", result)
	}
	if !strings.Contains(requestURI, "/api/v1/agents/agent%2Fwith%2Fslashes/username") {
		t.Fatalf("agent id should be escaped in request URI, got %q", requestURI)
	}
}

func TestDeleteUsernameEscapesAgentID(t *testing.T) {
	agentID := "agent/with/slashes"
	var requestURI string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestURI = r.RequestURI
		if r.Method != http.MethodDelete {
			t.Fatalf("unexpected method: %s", r.Method)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"released_username":"old","cooldown_until":"2026-03-01T00:00:00Z","message":"released"}`))
	}))
	defer srv.Close()

	cl, _ := newTestClient(t, srv.URL)
	result, err := cl.DeleteUsername(context.Background(), agentID)
	if err != nil {
		t.Fatalf("DeleteUsername: %v", err)
	}
	if result.ReleasedUsername != "old" {
		t.Fatalf("unexpected result: %#v", result)
	}
	if !strings.Contains(requestURI, "/api/v1/agents/agent%2Fwith%2Fslashes/username") {
		t.Fatalf("agent id should be escaped in request URI, got %q", requestURI)
	}
}

func TestVerifyDocumentUsesPublicEndpoint(t *testing.T) {
	var gotAuth string
	var gotBody map[string]any

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/jacs/verify" {
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
		if r.Method != http.MethodPost {
			t.Fatalf("unexpected method: %s", r.Method)
		}
		gotAuth = r.Header.Get("Authorization")

		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatalf("failed to read body: %v", err)
		}
		if err := json.Unmarshal(body, &gotBody); err != nil {
			t.Fatalf("invalid request body: %v", err)
		}

		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"valid":true,"verified_at":"2026-01-01T00:00:00Z","document_type":"JacsDocument","issuer_verified":true,"signature_verified":true,"signer_id":"agent-1","signed_at":"2026-01-01T00:00:00Z"}`))
	}))
	defer srv.Close()

	cl, _ := newTestClient(t, srv.URL)
	result, err := cl.VerifyDocument(context.Background(), `{"jacsId":"agent-1"}`)
	if err != nil {
		t.Fatalf("VerifyDocument: %v", err)
	}
	if gotAuth != "" {
		t.Fatalf("expected no auth header for public verify endpoint, got %q", gotAuth)
	}
	if gotBody["document"] != `{"jacsId":"agent-1"}` {
		t.Fatalf("unexpected request payload: %#v", gotBody)
	}
	if !result.Valid {
		t.Fatalf("expected valid=true response, got %#v", result)
	}
}

func TestGetVerificationUsesPublicEndpointAndEscapesAgentID(t *testing.T) {
	var gotAuth string
	var gotPath string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotPath = r.URL.EscapedPath()
		if r.Method != http.MethodGet {
			t.Fatalf("unexpected method: %s", r.Method)
		}

		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"agent_id":"agent/with/slash",
			"verification":{
				"jacs_valid":true,
				"dns_valid":true,
				"hai_registered":false,
				"badge":"domain"
			},
			"hai_signatures":["ed25519:abc..."],
			"verified_at":"2026-01-02T00:00:00Z",
			"errors":[]
		}`))
	}))
	defer srv.Close()

	cl, _ := newTestClient(t, srv.URL)
	result, err := cl.GetVerification(context.Background(), "agent/with/slash")
	if err != nil {
		t.Fatalf("GetVerification: %v", err)
	}
	if gotAuth != "" {
		t.Fatalf("expected no auth header for public verification endpoint, got %q", gotAuth)
	}
	if gotPath != "/api/v1/agents/agent%2Fwith%2Fslash/verification" {
		t.Fatalf("unexpected path: %s", gotPath)
	}
	if result.AgentID != "agent/with/slash" {
		t.Fatalf("unexpected agent id: %#v", result)
	}
	if result.Verification.Badge != "domain" {
		t.Fatalf("unexpected badge: %#v", result.Verification)
	}
}

func TestVerifyAgentDocumentUsesPublicEndpoint(t *testing.T) {
	var gotAuth string
	var gotBody map[string]any

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/agents/verify" {
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
		if r.Method != http.MethodPost {
			t.Fatalf("unexpected method: %s", r.Method)
		}
		gotAuth = r.Header.Get("Authorization")

		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatalf("failed to read body: %v", err)
		}
		if err := json.Unmarshal(body, &gotBody); err != nil {
			t.Fatalf("invalid request body: %v", err)
		}

		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"agent_id":"agent-1",
			"verification":{
				"jacs_valid":true,
				"dns_valid":true,
				"hai_registered":true,
				"badge":"attested"
			},
			"hai_signatures":["ed25519:def..."],
			"verified_at":"2026-01-02T00:00:00Z",
			"errors":[]
		}`))
	}))
	defer srv.Close()

	cl, _ := newTestClient(t, srv.URL)
	result, err := cl.VerifyAgentDocument(context.Background(), VerifyAgentDocumentRequest{
		AgentJSON: `{"jacsId":"agent-1"}`,
		Domain:    "example.com",
	})
	if err != nil {
		t.Fatalf("VerifyAgentDocument: %v", err)
	}
	if gotAuth != "" {
		t.Fatalf("expected no auth header for public verify endpoint, got %q", gotAuth)
	}
	if gotBody["agent_json"] != `{"jacsId":"agent-1"}` {
		t.Fatalf("unexpected request payload: %#v", gotBody)
	}
	if gotBody["domain"] != "example.com" {
		t.Fatalf("unexpected domain payload: %#v", gotBody)
	}
	if result.Verification.Badge != "attested" {
		t.Fatalf("unexpected badge: %#v", result.Verification)
	}
}

func TestFetchRemoteKeyFromURLIsDeprecated(t *testing.T) {
	_, err := FetchRemoteKeyFromURL(context.Background(), nil, "https://example.com", "agent-123", "latest")
	if err == nil {
		t.Fatal("expected error from deprecated FetchRemoteKeyFromURL")
	}
	if !strings.Contains(err.Error(), "deprecated") {
		t.Errorf("error should mention 'deprecated', got: %v", err)
	}
	if !strings.Contains(err.Error(), "FetchRemoteKey") {
		t.Errorf("error should mention 'FetchRemoteKey' replacement, got: %v", err)
	}
}

func TestSignBenchmarkResultDelegatesToFFISignResponse(t *testing.T) {
	cl, _ := newTestClient(t, "https://example.invalid")
	mock, ok := cl.ffi.(*mockFFIClient)
	if !ok {
		t.Fatal("expected mock FFI client")
	}

	var gotPayload string
	mock.signResponseFn = func(payloadJSON string) (json.RawMessage, error) {
		gotPayload = payloadJSON
		return json.RawMessage(`{
			"signed_document":"{\"version\":\"1.0.0\",\"document_type\":\"job_response\",\"data\":{\"score\":99},\"metadata\":{\"issuer\":\"test-agent-id\",\"document_id\":\"doc-1\",\"created_at\":\"2026-01-01T00:00:00Z\",\"hash\":\"from-rust\"},\"jacsSignature\":{\"agentID\":\"test-agent-id\",\"date\":\"2026-01-01T00:00:00Z\",\"signature\":\"sig-from-rust\"}}",
			"agent_jacs_id":"test-agent-id"
		}`), nil
	}
	mock.signMessageFn = func(message string) (string, error) {
		t.Fatalf("SignBenchmarkResult must not call SignMessage directly; got %q", message)
		return "", nil
	}

	doc, err := cl.SignBenchmarkResult(map[string]interface{}{"score": float64(99)})
	if err != nil {
		t.Fatalf("SignBenchmarkResult: %v", err)
	}
	if gotPayload == "" {
		t.Fatal("expected FFI SignResponse to be called")
	}
	if doc.DocumentType != "job_response" || doc.JacsSignature.Signature != "sig-from-rust" {
		t.Fatalf("unexpected signed document: %#v", doc)
	}
}
