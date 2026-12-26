//go:build cgo

package haiai

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestGetDnsRecordIsTheRecordOfTheAgent(t *testing.T) {
	domain, _, valid := loadDNSVectors(t)
	for _, agent := range valid {
		document, err := clientForAgent(t, agent).ExportAgentDocumentWithKey()
		if err != nil {
			t.Fatalf("ExportAgentDocumentWithKey: %v", err)
		}
		// Without a TTL it is 3600, and a trailing dot changes nothing.
		for _, name := range []string{domain, domain + "."} {
			record, err := GetDnsRecord(document, name, 0)
			if err != nil || record != agent.ZoneLine {
				t.Errorf("%s: got %q and %v", agent.Algorithm, record, err)
			}
		}
		record, err := GetDnsRecord(document, domain, 60)
		if err != nil || record != strings.Replace(agent.ZoneLine, " 3600 ", " 60 ", 1) {
			t.Errorf("%s: got %q and %v", agent.Algorithm, record, err)
		}
	}

	wrong := agentDocumentWithKey(valid[0])
	wrong["jacsPublicKey"] = valid[1].PublicKeyPEM
	agentJSON, err := json.Marshal(wrong)
	if err != nil {
		t.Fatal(err)
	}
	if record, err := GetDnsRecord(string(agentJSON), domain, 0); err == nil {
		t.Errorf("expected an error for the key of another agent, got %q", record)
	}
}
