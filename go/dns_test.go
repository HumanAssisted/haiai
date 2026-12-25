package haiai

import (
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
)

// ===========================================================================
// DNS record tests
// ===========================================================================

// dnsVectorAgent is one agent of the file that JACS and haiai share.
type dnsVectorAgent struct {
	AgentID       string `json:"agent_id"`
	PublicKeyPEM  string `json:"public_key_pem"`
	TxtValue      string `json:"txt_value"`
	ZoneLine      string `json:"zone_line"`
	PublicKeyHash string `json:"signature_public_key_hash"`
	Algorithm     string `json:"algorithm"`
}

func loadDNSVectors(t *testing.T) (domain, recordName string, valid []dnsVectorAgent) {
	t.Helper()
	data, err := os.ReadFile("../fixtures/dns_record_vectors.json")
	if err != nil {
		t.Fatalf("read DNS vectors: %v", err)
	}
	var vectors struct {
		Domain     string           `json:"domain"`
		RecordName string           `json:"record_name"`
		Valid      []dnsVectorAgent `json:"valid"`
		ValidSPKI  []dnsVectorAgent `json:"valid_spki"`
	}
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatalf("decode DNS vectors: %v", err)
	}
	return vectors.Domain, vectors.RecordName, append(vectors.Valid, vectors.ValidSPKI...)
}

func TestGetSetupInstructionsReturnsTheNativeRecord(t *testing.T) {
	domain, name, valid := loadDNSVectors(t)
	agent := valid[0]
	var gotDomain string
	var gotTTL uint32
	mock := &mockFFIClient{getSetupInstructionsFn: func(domain string, ttl uint32) (json.RawMessage, error) {
		gotDomain, gotTTL = domain, ttl
		return json.Marshal(map[string]interface{}{
			"dns_owner":         name + ".",
			"dns_record_value":  agent.TxtValue,
			"dns_record_bind":   agent.ZoneLine,
			"provider_commands": map[string]string{"bind": agent.ZoneLine},
		})
	}}
	client := &Client{ffi: mock}

	record, err := client.GetSetupInstructions(domain, 300)
	if err != nil {
		t.Fatalf("GetSetupInstructions: %v", err)
	}
	if gotDomain != domain || gotTTL != 300 {
		t.Errorf("native call got domain %q and TTL %d", gotDomain, gotTTL)
	}
	if record.DNSOwner != name+"." || record.DNSRecordValue != agent.TxtValue ||
		record.DNSRecordBind != agent.ZoneLine || record.ProviderCommands["bind"] != agent.ZoneLine {
		t.Errorf("record differs from the native one: %+v", record)
	}

	if _, err := client.GetSetupInstructions(domain, 0); err != nil || gotTTL != 3600 {
		t.Errorf("expected default TTL 3600, got %d (%v)", gotTTL, err)
	}
}

// An agent document holds no public key, so no record made from it can match.
func TestGetDnsRecordNeedsTheKey(t *testing.T) {
	domain, _, valid := loadDNSVectors(t)
	document := agentDocumentWithKey(valid[0])
	delete(document, "jacsPublicKey")
	agentJSON, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	record, err := GetDnsRecord(string(agentJSON), domain, 0)
	if record != "" || err == nil || !strings.Contains(err.Error(), "Client.ExportAgentDocumentWithKey") {
		t.Errorf("expected an error that names the source of the key, got %q and %v", record, err)
	}
	if _, err := GetDnsRecord("not-json", domain, 0); err == nil {
		t.Error("expected an error for invalid JSON")
	}
}

// clientForAgent is a client whose native signer holds an agent of the vectors.
func clientForAgent(t *testing.T, agent dnsVectorAgent) *Client {
	t.Helper()
	document := agentDocumentWithKey(agent)
	delete(document, "jacsPublicKey")
	agentJSON, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	return &Client{jacsID: agent.AgentID, ffi: &mockFFIClient{
		exportRegistrationIdentityFn: func() (json.RawMessage, error) {
			return json.Marshal(map[string]string{
				"agent_json":     string(agentJSON),
				"public_key_pem": agent.PublicKeyPEM,
			})
		},
	}}
}

func TestExportedDocumentGivesTheKeyDocument(t *testing.T) {
	_, _, valid := loadDNSVectors(t)
	for _, agent := range valid {
		document, err := clientForAgent(t, agent).ExportAgentDocumentWithKey()
		if err != nil {
			t.Fatalf("ExportAgentDocumentWithKey: %v", err)
		}
		result, err := GetWellKnownJson(document)
		if err != nil {
			t.Fatalf("GetWellKnownJson: %v", err)
		}
		if result["publicKey"] != agent.PublicKeyPEM || result["agentId"] != agent.AgentID {
			t.Errorf("unexpected key document: %v", result)
		}
	}
}

// ===========================================================================
// GetWellKnownJson tests
// ===========================================================================

// agentDocumentWithKey is an agent document of the shared vectors with its key.
func agentDocumentWithKey(agent dnsVectorAgent) map[string]interface{} {
	return map[string]interface{}{
		"jacsId":        agent.AgentID,
		"jacsVersion":   "version-1",
		"jacsPublicKey": agent.PublicKeyPEM,
		"jacsSignature": map[string]interface{}{
			"publicKeyHash":    agent.PublicKeyHash,
			"signingAlgorithm": agent.Algorithm,
		},
	}
}

func wellKnownJSON(t *testing.T, document map[string]interface{}) (map[string]interface{}, error) {
	t.Helper()
	agentJSON, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	return GetWellKnownJson(string(agentJSON))
}

func TestGetWellKnownJsonBasic(t *testing.T) {
	_, _, valid := loadDNSVectors(t)
	for _, agent := range valid {
		result, err := wellKnownJSON(t, agentDocumentWithKey(agent))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := map[string]interface{}{
			"publicKey":     agent.PublicKeyPEM,
			"publicKeyHash": agent.PublicKeyHash,
			"algorithm":     agent.Algorithm,
			"agentId":       agent.AgentID,
			"agentVersion":  "version-1",
		}
		if !reflect.DeepEqual(result, want) {
			t.Errorf("unexpected key document: %v", result)
		}
	}
}

func TestGetWellKnownJsonFallbackAgentId(t *testing.T) {
	_, _, valid := loadDNSVectors(t)
	document := agentDocumentWithKey(valid[0])
	delete(document, "jacsId")
	document["agentId"] = "fallback-id"
	result, err := wellKnownJSON(t, document)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result["agentId"] != "fallback-id" {
		t.Errorf("expected fallback agentId, got '%v'", result["agentId"])
	}
}

func TestGetWellKnownJsonSerializesToJSON(t *testing.T) {
	_, _, valid := loadDNSVectors(t)
	result, err := wellKnownJSON(t, agentDocumentWithKey(valid[0]))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	data, err := json.Marshal(result)
	if err != nil {
		t.Fatalf("failed to marshal: %v", err)
	}
	if len(data) == 0 {
		t.Error("expected non-empty JSON")
	}
}

func TestGetWellKnownJsonInvalidJSON(t *testing.T) {
	_, err := GetWellKnownJson("not-json")
	if err == nil {
		t.Fatal("expected error for invalid JSON")
	}
}

// Verifiers refuse a key document without one of its fields.
func TestGetWellKnownJsonMissingField(t *testing.T) {
	_, _, valid := loadDNSVectors(t)
	missing := map[string]string{
		"jacsPublicKey": "publicKey",
		"jacsSignature": "publicKeyHash",
		"jacsId":        "agentId",
		"jacsVersion":   "agentVersion",
	}
	for field, name := range missing {
		document := agentDocumentWithKey(valid[0])
		delete(document, field)
		_, err := wellKnownJSON(t, document)
		if err == nil || !strings.Contains(err.Error(), "gives no "+name+".") ||
			!strings.Contains(err.Error(), "Client.ExportAgentDocumentWithKey") {
			t.Errorf("expected an error about %s, got %v", name, err)
		}
	}
}
