package haiai

import (
	"encoding/json"
	"fmt"
)

// getStringField extracts a string value from a map, returning "" if not found.
func getStringField(doc map[string]interface{}, key string) string {
	if v, ok := doc[key].(string); ok {
		return v
	}
	return ""
}

// missingFieldError says how to complete an agent document.
func missingFieldError(field string) error {
	return newErrorWithAction(ErrKeyNotFound,
		"Client.ExportAgentDocumentWithKey returns a complete document",
		"the agent document gives no %s", field)
}

// GetDnsRecord returns the DNS record of an agent as one zone-file line:
// _v1.agent.jacs.<domain>. <ttl> IN TXT "v=jacs; ...". If ttl is 0, it defaults
// to 3600. JACS builds the record, so this needs cgo and libhaiigo.
//
// The record holds a digest of the raw public key. The agentJSON should be a
// serialized JACS agent document with the agent's PEM key added as
// "jacsPublicKey", because the document alone holds no public key.
// [Client.ExportAgentDocumentWithKey] returns such a document. For the loaded
// agent, [Client.GetSetupInstructions] also gives the parts of the record.
func GetDnsRecord(agentJSON string, domain string, ttl uint32) (string, error) {
	var doc map[string]interface{}
	if err := json.Unmarshal([]byte(agentJSON), &doc); err != nil {
		return "", fmt.Errorf("failed to parse agent JSON: %w", err)
	}
	if getStringField(doc, "jacsPublicKey") == "" {
		return "", missingFieldError("jacsPublicKey")
	}
	if ttl == 0 {
		ttl = 3600
	}
	raw, err := dnsRecordForDocument(agentJSON, domain, ttl)
	if err != nil {
		return "", wrapError(ErrJacsOpFailed, err, "no DNS record for the agent document")
	}
	var record string
	if err := json.Unmarshal(raw, &record); err != nil {
		return "", wrapError(ErrInvalidResponse, err, "failed to decode the DNS record")
	}
	return record, nil
}

// GetWellKnownJson returns the public key document of an agent, to serve as
// /.well-known/jacs-pubkey.json.
//
// The agentJSON should be a serialized JACS agent document with the agent's PEM
// key added as "jacsPublicKey", because the document alone holds no public key.
// [Client.ExportAgentDocumentWithKey] returns such a document. Without the key,
// or without the signature that names its hash and algorithm, verifiers would
// refuse the result, so the function returns an error.
//
// Keys: publicKey, publicKeyHash, algorithm, agentId, agentVersion.
func GetWellKnownJson(agentJSON string) (map[string]interface{}, error) {
	var doc map[string]interface{}
	if err := json.Unmarshal([]byte(agentJSON), &doc); err != nil {
		return nil, fmt.Errorf("failed to parse agent JSON: %w", err)
	}

	jacsID := getStringField(doc, "jacsId")
	if jacsID == "" {
		jacsID = getStringField(doc, "agentId")
	}
	sig, _ := doc["jacsSignature"].(map[string]interface{})

	document := map[string]interface{}{
		"publicKey":     getStringField(doc, "jacsPublicKey"),
		"publicKeyHash": getStringField(sig, "publicKeyHash"),
		"algorithm":     getStringField(sig, "signingAlgorithm"),
		"agentId":       jacsID,
		"agentVersion":  getStringField(doc, "jacsVersion"),
	}
	for _, field := range []string{"publicKey", "publicKeyHash", "algorithm", "agentId", "agentVersion"} {
		if document[field] == "" {
			return nil, missingFieldError(field)
		}
	}
	return document, nil
}
