//go:build cgo

package haiai

import (
	"encoding/json"

	"github.com/HumanAssisted/haiai-go/ffi"
)

var _ FFIDNSClient = (*ffi.Client)(nil)

// newFFIClientFromConfig creates a real FFI client from the config JSON.
// This version is compiled when CGo is enabled and libhaiigo is available.
func newFFIClientFromConfig(configJSON string) (FFIClient, error) {
	return ffi.NewClient(configJSON)
}

func dnsRecordForDocument(agentJSON, domain string, ttl uint32) (json.RawMessage, error) {
	return ffi.DNSRecordForDocument(agentJSON, domain, ttl)
}
