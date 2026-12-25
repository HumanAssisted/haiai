// Copyright (c) 2026 Human Assisted Intelligence, Inc.
//
// Use of this software is governed by the Business Source License 1.1
// included in the LICENSE file.
//
// SPDX-License-Identifier: BUSL-1.1

// Client
export { HaiClient, DEFAULT_BASE_URL, HYBRID_ALGORITHM, registerNewAgent } from './client.js';

// Agent (high-level wrapper with agent.email.* namespace)
export { Agent, EmailNamespace } from './agent.js';
export type { AgentOptions, SendOptions } from './agent.js';

// MIME construction
export { buildRfc5322Email } from './mime.js';
export type { MimeSendEmailOptions, MimeEmailAttachment } from './mime.js';

// Signing (all crypto delegated to JACS core)
export {
  unwrapSignedEvent,
  signResponse,
  SIGNED_JOB_RESPONSE_CONTRACT,
  SIGNED_JOB_RESPONSE_VERSION,
  getServerKeys,
  clearServerKeysCache,
  canonicalJson,
} from './signing.js';
export type { JacsDocument, SignedJobResponsePayloadV2 } from './signing.js';

// Verify link
export { generateVerifyLink, MAX_VERIFY_URL_LEN, MAX_VERIFY_DOCUMENT_BYTES } from './verify.js';

// JACS CLI passthrough helpers
export { runJacsCli, resolveJacsCliBin } from './jacs.js';
export type { RunJacsCliOptions } from './jacs.js';

// Framework integrations (LangGraph/LangChain, MCP, Agent SDK wrapper)
export {
  langchainSignedTool,
  langgraphWrapToolCall,
  langgraphToolNode,
  createJacsLangchainTools,
  createJacsMcpTransportProxy,
  getJacsMcpToolDefinitions,
  registerJacsMcpTools,
  createAgentSdkToolWrapper,
  verifyAgentSdkPayload,
} from './integrations.js';
export type {
  JacsModuleError,
  AgentSdkSigningClient,
  AgentSdkToolWrapperOptions,
} from './integrations.js';

// A2A integration wrappers (portable JACS MCP and @hai.ai/jacs/a2a)
export {
  signAgentCardV1,
  getA2AIntegration,
  quickstartA2A,
  exportAgentCard,
  signArtifact,
  verifyArtifact,
  createChainOfCustody,
  generateWellKnownDocuments,
  assessRemoteAgent,
  trustA2AAgent,
  mergeAgentJsonWithAgentCard,
  registerWithAgentCard,
  onMediatedBenchmarkJob,
} from './a2a.js';
export type {
  A2ACardRoute,
  SignedA2ACard,
  A2ATrustPolicy,
  GetA2AIntegrationOptions,
  QuickstartA2AOptions,
  RegisterWithAgentCardOptions,
  RegisterWithAgentCardResult,
  A2AMediatedJobOptions,
} from './a2a.js';

// Config
export { loadConfig, loadPrivateKey } from './config.js';

// SSE parser
export { parseSseStream } from './sse.js';

// WebSocket helpers
export { openWebSocket, wsRecv, wsEventStream } from './ws.js';
export type { WsLike } from './ws.js';

// Errors
export {
  HaiError,
  AuthenticationError,
  HaiConnectionError,
  WebSocketError,
  RegistrationError,
  BenchmarkError,
  SSEError,
  HaiApiError,
  EmailNotActiveError,
  RecipientNotFoundError,
  RateLimitedError,
} from './errors.js';

// Types
export type {
  HaiClientOptions,
  AgentConfig,
  EventType,
  HaiEvent,
  ConnectionMode,
  BenchmarkTier,
  BenchmarkJob,
  BenchmarkJobConfig,
  TranscriptMessage,
  ConversationTurn,
  HelloWorldResult,
  RegistrationResult,
  SetupInstructions,
  FreeChaoticResult,
  ProRunResult,
  DnsCertifiedResult,
  EnterpriseRunResult,
  FullyCertifiedResult,
  BenchmarkResult,
  JobResponseResult,
  VerifyAgentResult,
  RegistrationEntry,
  UpdateUsernameResult,
  DeleteUsernameResult,
  JobResponse,
  AgentCapability,
  ConnectOptions,
  OnBenchmarkJobOptions,
  ProRunOptions,
  DnsCertifiedRunOptions,
  FreeChaoticRunOptions,
  EmailAttachment,
  EmailGenerationType,
  SendEmailOptions,
  SendEmailResult,
  EmailMessage,
  MusubiSummary,
  RawEmailResult,
  ListMessagesOptions,
  SearchOptions,
  EmailStatus,
  EmailVolumeInfo,
  EmailDeliveryInfo,
  EmailReputationInfo,
  Contact,
  ForwardOptions,
  EmailTemplate,
  CreateEmailTemplateOptions,
  UpdateEmailTemplateOptions,
  ListEmailTemplatesOptions,
  ListEmailTemplatesResult,
  KeyRegistryResponse,
  EmailVerificationResultV2,
  FieldStatus,
  FieldResult,
  ChainEntry,
  PublicKeyInfo,
  BadgeLevel,
  VerificationResult,
  DocumentVerificationResult,
  AdvancedBadgeLevel,
  AdvancedVerificationStatus,
  AdvancedVerificationResult,
  RotateKeysOptions,
  RotationResult,
  VerifyAgentDocumentOnHaiOptions,
  HaiErrorCode,
  ApiErrorResponse,
  // Layer 8: Local Media (TASK_008)
  SignTextOptions,
  SignTextResult,
  VerifyTextOptions,
  VerifyTextSignature,
  VerifyTextResult,
  SignImageOptions,
  SignImageResult,
  VerifyImageOptions,
  VerifyImageResult,
  ExtractMediaSignatureOptions,
  ExtractMediaSignatureResult,
} from './types.js';
