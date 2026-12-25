package haiai

import "encoding/json"

// FFIRegistrationClient extends FFIClient with the native signer's paired
// registration export. Existing custom clients can continue to provide
// explicit registration material through the original FFIClient interface.
type FFIRegistrationClient interface {
	FFIClient
	ExportRegistrationIdentity() (json.RawMessage, error)
}

// FFIDNSClient extends FFIRegistrationClient with the native calls for the DNS
// record of an agent. It is separate so that existing custom clients keep
// compiling.
type FFIDNSClient interface {
	FFIRegistrationClient
	VerifyAgentDnsRecord(domain, agentID, publicKeyPEM string) (json.RawMessage, error)
	GetSetupInstructions(domain string, ttl uint32) (json.RawMessage, error)
}

// FFIClient defines the interface for the Rust FFI layer.
// This is satisfied by ffi.Client (CGo) and by test mocks.
// Every method returns either json.RawMessage (the "ok" payload) or an error.
type FFIClient interface {
	Close()

	// Registration & Identity
	Hello(includeTest bool) (json.RawMessage, error)
	Register(optionsJSON string) (json.RawMessage, error)
	RegisterNewAgent(optionsJSON string) (json.RawMessage, error)
	RotateKeys(optionsJSON string) (json.RawMessage, error)
	UpdateAgent(agentData string) (json.RawMessage, error)
	SubmitResponse(paramsJSON string) (json.RawMessage, error)
	VerifyStatus(agentID string) (json.RawMessage, error)

	// Username
	UpdateUsername(agentID, username string) (json.RawMessage, error)
	DeleteUsername(agentID string) (json.RawMessage, error)

	// Email Core
	SendEmail(optionsJSON string) (json.RawMessage, error)
	SendSignedEmail(optionsJSON string) (json.RawMessage, error)
	ListMessages(optionsJSON string) (json.RawMessage, error)
	UpdateLabels(paramsJSON string) (json.RawMessage, error)
	GetEmailStatus() (json.RawMessage, error)
	GetMessage(messageID string) (json.RawMessage, error)
	GetRawEmail(messageID string) (json.RawMessage, error)
	GetUnreadCount() (json.RawMessage, error)

	// Email Actions
	MarkRead(messageID string) error
	MarkUnread(messageID string) error
	DeleteMessage(messageID string) error
	Archive(messageID string) error
	Unarchive(messageID string) error
	ReplyWithOptions(paramsJSON string) (json.RawMessage, error)
	Forward(paramsJSON string) (json.RawMessage, error)

	// Search & Contacts
	SearchMessages(optionsJSON string) (json.RawMessage, error)
	Contacts() (json.RawMessage, error)

	// Key Operations
	FetchRemoteKey(jacsID, version string) (json.RawMessage, error)
	FetchKeyByHash(hash string) (json.RawMessage, error)
	FetchKeyByEmail(email string) (json.RawMessage, error)
	FetchKeyByDomain(domain string) (json.RawMessage, error)
	FetchAllKeys(jacsID string) (json.RawMessage, error)

	// Verification
	VerifyDocument(document string) (json.RawMessage, error)
	GetVerification(agentID string) (json.RawMessage, error)
	VerifyAgentDocument(requestJSON string) (json.RawMessage, error)

	// Benchmarks
	Benchmark(name, tier string) (json.RawMessage, error)
	FreeRun(transport string) (json.RawMessage, error)
	ProRun(optionsJSON string) (json.RawMessage, error)
	EnterpriseRun() error

	// JACS Delegation
	BuildAuthHeader() (string, error)
	BuildRequestAuthHeader(requestJSON string) (string, error)
	SignMessage(message string) (string, error)
	SignResponse(payloadJSON string) (json.RawMessage, error)
	CanonicalJSON(valueJSON string) (string, error)
	VerifyA2AArtifact(wrappedJSON string) (json.RawMessage, error)
	ExportAgentJSON() (json.RawMessage, error)

	// Client State
	JacsID() (string, error)
	BaseURL() (string, error)
	HaiAgentID() (string, error)
	AgentEmail() (string, error)
	SetHaiAgentID(id string) error
	SetAgentEmail(email string) error

	// Server Keys
	FetchServerKeys() (json.RawMessage, error)

	// Email Sign/Verify (raw, base64-encoded)
	SignEmailRaw(rawEmailB64 string) (json.RawMessage, error)
	VerifyEmailRaw(rawEmailB64 string) (json.RawMessage, error)

	// Agreements
	SaveAgreement(requestJSON string) (json.RawMessage, error)
	SearchAgreements(requestJSON string) (json.RawMessage, error)
	GetAgreement(agreementID string) (json.RawMessage, error)
	CountersignAgreement(agreementID, requestJSON string) (json.RawMessage, error)
	CreateAgreementV2(inputJSON string) (json.RawMessage, error)
	ApplyAgreementV2(document, mutationJSON string) (json.RawMessage, error)
	SignAgreementV2(document, role string) (json.RawMessage, error)
	VerifyAgreementV2(document string) (json.RawMessage, error)
	DetectAgreementBranchConflict(baseDocument, leftDocument, rightDocument string) (json.RawMessage, error)
	MergeAgreementTranscriptBranches(baseDocument, leftDocument, rightDocument string) (json.RawMessage, error)
	ResolveAgreementBranchConflict(baseDocument, previousDocument, sideBranchDocument, resolutionJSON string) (json.RawMessage, error)

	// Local Media (Layer 8 / TASK_009)
	SignText(path, optsJSON string) (json.RawMessage, error)
	VerifyText(path, optsJSON string) (json.RawMessage, error)
	SignImage(inPath, outPath, optsJSON string) (json.RawMessage, error)
	VerifyImage(filePath, optsJSON string) (json.RawMessage, error)
	ExtractMediaSignature(filePath, optsJSON string) (json.RawMessage, error)

	// Attestations
	CreateAttestation(paramsJSON string) (json.RawMessage, error)
	ListAttestations(paramsJSON string) (json.RawMessage, error)
	GetAttestation(agentID, docID string) (json.RawMessage, error)
	VerifyAttestation(document string) (json.RawMessage, error)

	// Email Templates
	CreateEmailTemplate(optionsJSON string) (json.RawMessage, error)
	ListEmailTemplates(optionsJSON string) (json.RawMessage, error)
	GetEmailTemplate(templateID string) (json.RawMessage, error)
	UpdateEmailTemplate(templateID, optionsJSON string) (json.RawMessage, error)
	DeleteEmailTemplate(templateID string) (json.RawMessage, error)

	// SSE Streaming
	ConnectSSE() (uint64, error)
	SSENextEvent(handleID uint64) (json.RawMessage, error)
	SSEClose(handleID uint64)

	// WebSocket Streaming
	ConnectWS() (uint64, error)
	WSNextEvent(handleID uint64) (json.RawMessage, error)
	WSClose(handleID uint64)

	// JACS Document Store — 14 generic + 4 D5 + 3 D9 + 5 conflict = 26 methods.
	//
	// The five array-returning trait methods (`ListDocuments`,
	// `GetDocumentVersions`, `QueryByType`, `QueryByField`, `QueryByAgent`)
	// surface as `[]string` because `RemoteJacsProvider` returns
	// `Vec<String>`. The existing mock-only test suite previously declared
	// them as `(json.RawMessage, error)` with `{"items":[]}` staged values;
	// that's a contract bug fixed alongside the cgo wiring (TASK_004).
	StoreDocument(signedJSON string) (string, error)
	SignAndStore(dataJSON string) (json.RawMessage, error)
	GetDocument(key string) (string, error)
	GetLatestDocument(docID string) (string, error)
	GetDocumentVersions(docID string) ([]string, error)
	ListDocuments(jacsType string) ([]string, error)
	RemoveDocument(key string) error
	UpdateDocument(docID, signedJSON string) (json.RawMessage, error)
	SearchDocuments(query string, limit, offset int) (json.RawMessage, error)
	QueryByType(docType string, limit, offset int) ([]string, error)
	QueryByField(field, value string, limit, offset int) ([]string, error)
	QueryByAgent(agentID string, limit, offset int) ([]string, error)
	StorageCapabilities() (json.RawMessage, error)
	SaveDocument(requestJSON string) (json.RawMessage, error)

	// D5 — MEMORY / SOUL convenience wrappers
	SaveMemory(content string) (string, error)
	SaveSoul(content string) (string, error)
	GetMemory() (string, error)
	GetSoul() (string, error)

	// D9 — typed-content helpers
	StoreTextFile(path string) (string, error)
	StoreImageFile(path string) (string, error)
	GetRecordBytes(key string) ([]byte, error)

	// Conflict documents
	ConflictCreate(bodyJSON string) (json.RawMessage, error)
	ConflictUpdate(keyOrID, mutationJSON string) (json.RawMessage, error)
	ConflictGet(key string) (string, error)
	ConflictList(limit, offset int) ([]string, error)
	ConflictCheckReadiness(keyOrID string) (json.RawMessage, error)
}
