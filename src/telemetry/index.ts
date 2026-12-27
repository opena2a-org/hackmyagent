/**
 * Telemetry module -- community contribution of scan summaries.
 */

export {
  getContributorToken,
  generateContributorToken,
  buildScanEvent,
  buildLocalScanEvent,
  buildContributionPayloadFromDir,
  queueEvent,
  queueAndMaybeFlush,
  flushQueue,
  submitContribution,
  type ContributionEvent,
  type ContributionBatch,
} from './contribute';

export {
  isContributeEnabled,
  shouldPromptContribute,
  incrementScanCount,
  saveContributeChoice,
  showContributePrompt,
  recordScanAndMaybeShowTip,
  _resetBackend,
} from './opt-in';
