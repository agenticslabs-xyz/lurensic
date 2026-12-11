/**
 * Everything that runs on every supported runtime. The entry points add the
 * engine and the features that depend on the runtime.
 */
export { Lurensic } from './lurensic.js';
export { LurensicCoreError } from './core.js';
export {
  callbackDestination,
  consoleDestination,
  detectDestination,
  escapeSlack,
  formatSlack,
  memoryDestination,
  slackDestination,
  webhookDestination,
  // The names before 0.4.0.
  callbackSink,
  consoleSink,
  detectSink,
  memorySink,
  slackSink,
  webhookSink,
} from './destinations.js';
export { verifyChain, type ChainResult } from './chain.js';
export { safeToActOnSubject, wasLured } from './act.js';
export { callbackEnforcer, formatBlocklist, webhookEnforcer, type BlocklistFormat } from './enforce.js';
export { FetchGuard, hostWaitUntil, lurensic, lurensicContext, peerAddress, subjectOf,type FetchAdapterOptions, type GuardedApp, type LurensicContext } from './fetch.js';
export { storeDriver, STORE_HELP, type StoreDriver } from './store.js';
export { SEVERITY_RANK } from './types.js';
export { BUILD_ID, PACKAGE_VERSION } from './build-info.js';
export { CLIENT_ADDRESS_PRESETS, resolveClientAddress, type ClientAddressPreset, type ClientAddressSetting } from './address.js';
export { baitProblem, envNames, MAX_BAIT_ENV } from './bait-rules.js';
export type {
  Bait,
  CanaryOptions,
  BodyKind,
  CanaryPromptOptions,
  OutputContext,
  OutputFinding,
  ContainedMachine,
  ContainmentOptions,
  CoreAction,
  Enforcer,
  EventRecord,
  ExtensionContext,
  ExtensionDetection,
  ExtensionResponse,
  ExtensionRule,
  HttpRequest,
  LurensicEvent,
  LurensicExtension,
  LurensicOptions,
  LurensicStats,
  Mode,
  ResponseFacts,
  ResponseSample,
  SessionState,
  Severity,
  Destination,
  Sink,
  Verdict,
} from './types.js';
