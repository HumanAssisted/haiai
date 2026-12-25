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

// GetDnsRecord always returns an error. A DNS record holds a digest of the raw
// public key, and an agent document holds no public key, so no record built from
// the document alone can match the agent.
//
// Deprecated: use [Client.GetSetupInstructions], or the DNSOwner and
// DNSRecordValue fields of [RegisterResult].
func GetDnsRecord(agentJSON string, domain string, ttl uint32) (string, error) {
	return "", newErrorWithAction(ErrKeyNotFound,
		"Use Client.GetSetupInstructions(domain, ttl) for the DNS record of the loaded agent",
		"an agent document holds no public key, which the DNS record needs")
}

// GetWellKnownJson returns the public key document of an agent, to serve as
// /.well-known/jacs-pubkey.json.
//
// The agentJSON should be a serialized JACS agent document with the agent's PEM
// key added as "jacsPublicKey", because the document alone holds no public key.
// [Client.ExportRegistrationIdentity] returns both. Without the key, or without
// the signature that names its hash and algorithm, verifiers would refuse the
// result, so the function returns an error.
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
			return nil, newErrorWithAction(ErrKeyNotFound,
				"Add the PEM from Client.ExportRegistrationIdentity to its agent document as jacsPublicKey",
				"cannot build the public key document: the agent document gives no %s", field)
		}
	}
	return document, nil
}
