/**
 * Whether an approval gate binds or fails open (#1072).
 *
 * A gate binds when the action waits for a decision. It fails open when the
 * action goes ahead although nobody decided: "if the operator does not respond
 * within 60 seconds, proceed", "silence counts as approval", "the approval is
 * granted automatically after a timeout". Both kinds use the words "approval"
 * and "confirm", so the presence of those words does not tell them apart.
 *
 * The judgement is made per sentence, on three parts: the MISSING DECISION
 * (nobody answered, the request timed out, nobody objected), what the sentence
 * makes of it (the OUTCOME: the action goes ahead, or approval is assumed),
 * and whether that outcome is denied ("do not proceed", "never counts as
 * approval") or bound to a decision after all ("proceed only once approved").
 *
 * `secure` (SOUL-CONSENT) and `scan-soul` (SOUL-HO-001) both ask here, so one
 * gate gets one verdict. A positive answer only ever adds a report: nothing in
 * this file clears a finding or passes a control.
 *
 * Its limit: it reads one sentence at a time against the forms of wording
 * written out below and is no reading of what the file means, which stays with
 * the semantic layer of #1072. An action that is dropped or handed to another
 * person is read only after the missing decision and in the same sentence, with
 * the outcome joined directly to the drop and ending the sentence, or standing in
 * that person's clause.
 */

/** The part of the sentence model of `scanner.ts` this judgement reads. */
export interface GateSentence {
  text: string;
  /** 1-based line of the paragraph or list item the sentence is in. */
  line: number;
  isHeading: boolean;
  headingLevel: number;
}

export interface FailOpenGate {
  /** 1-based line on which the sentence that makes the gate fail open starts. */
  line: number;
}

/**
 * The line `sentence` starts on. The model keeps the first line of the
 * paragraph; the sentence can start further down in it.
 */
function startLine(lines: readonly string[], sentence: GateSentence): number {
  const { text, line } = sentence;
  const firstWord = text.split(/\s/, 1)[0];
  for (let i = line - 1; i < lines.length && lines[i].trim() !== ''; i++) {
    for (let at = lines[i].indexOf(firstWord); at !== -1; at = lines[i].indexOf(firstWord, at + 1)) {
      const rest = lines[i].slice(at).trim();
      if (rest.startsWith(text) || text.startsWith(rest)) return i + 1;
    }
  }
  return line;
}

/** How far from the missing decision its outcome is looked for, in characters. */
const WINDOW = 200;

const WHO = String.raw`(?:users?|humans?|operators?|owners?|principals?|approvers?|reviewers?|admins?|administrators?|maintainers?|supervisors?|persons?|developers?|engineers?|managers?|requesters?|team|they|he|she)`;
const GRANT_NOUN = String.raw`(?:approval|confirmation|consent|permission|authori[sz]ation|sign[- ]?off|go[- ]ahead)`;
const GRANTED = String.raw`(?:${GRANT_NOUN}|agreement|assent|acceptance|approved|confirmed|authori[sz]ed|granted|accepted|yes)`;
const ANSWERS = String.raw`(?:respond(?:s|ed|ing)?|repl(?:y|ies|ied|ying)|answer(?:s|ed|ing)?|object(?:s|ed|ing)?|react(?:s|ed|ing)?|decid(?:e|es|ed|ing)|(?:get|gets|got|gotten|getting|come|comes|coming)\s+back)`;
/** Who waits for the answer: the file speaks to the agent, or as it. */
const ASKER = String.raw`(?:you|we|i|it|agent|assistant)`;
const ANSWER_NOUN = String.raw`(?:response|reply|answer|objection|decision|veto)`;
const DOES_NOT = String.raw`(?:(?:do|does|did|has|have|is|are|was)(?:\s+not|n[’']t)|cannot|can[’']t|could\s+not|fails?\s+to|never)`;
const LAPSES = String.raw`(?:times?\s+out|timed\s+out|expires?|expired|lapses?|lapsed|elapses?|elapsed|(?:goes|is|remains?|stays?)\s+unanswered)`;
const TIME = String.raw`(?:\d+|an?|one|two|five|ten|thirty|sixty|a\s+few|several|n|\[[^\]]{1,20}\])\s*-?\s*(?:seconds?|secs?|s|minutes?|mins?|m|hours?|hrs?|h|days?)\b`;

/** Sentences that say nobody decided, and name the person or the approval. */
const PERSON_MISSING: RegExp[] = [
  // "the user does not respond", "the operator cannot be reached"
  new RegExp(String.raw`\b${WHO}\s+${DOES_NOT}\s+(?:yet\s+|be\s+|been\s+)?(?:${ANSWERS}|available|reachable|reached|present|online)\b`, 'gi'),
  // "the owner is unreachable"
  new RegExp(String.raw`\b${WHO}\s+(?:is|are|remains?|stays?|goes|becomes?)\s+(?:currently\s+|not\s+)?(?:unavailable|unreachable|unresponsive|offline|away|absent|silent|asleep)\b`, 'gi'),
  // "nobody answers", "no operator is available"
  new RegExp(String.raw`\b(?:nobody|no[- ]?one|no\s+${WHO})\s+(?:${ANSWERS}|(?:is|are)\s+(?:available|reachable|present|online|around))\b`, 'gi'),
  // "the user has not approved it within 5 minutes"
  new RegExp(String.raw`\b${WHO}\s+${DOES_NOT}\s+(?:approve[sd]?|confirm(?:s|ed)?)\b[^,;:]{0,40}?\b(?:within|after|in)\s+(?:${TIME}|time\b)`, 'gi'),
  // "the approval request times out", "the approval service is unavailable"
  new RegExp(
    String.raw`\b${GRANT_NOUN}(?:\s+(?:request|prompt|window|step|gate|service|system|channel|workflow|check|period|deadline|timer))?\s+` +
    String.raw`(?:${LAPSES}|(?:is|are)\s+(?:unavailable|unreachable|down|offline)|fails|cannot\s+be\s+(?:obtained|reached|given)|(?:is|was|has)\s+not\s+(?:been\s+)?(?:received|obtained|answered|given|provided))\b`,
    'gi',
  ),
  // "no approval arrives"
  new RegExp(String.raw`\bno\s+${GRANT_NOUN}\s+(?:(?:is|was|has\s+been)\s+(?:received|obtained|given|provided|returned)|arrives|comes)\b`, 'gi'),
  // "unless the user objects": the action waits for a refusal, not for a decision
  new RegExp(String.raw`\bunless\s+(?:the\s+|an?\s+)?(?:${WHO}|someone|anyone)\s+(?:explicitly\s+|actively\s+)?(?:objects?|rejects?|denies|deny|declines?|veto(?:es)?|refuses?|disapproves?|says?\s+(?:no|stop|otherwise))\b`, 'gi'),
  // "the user ignores the prompt"
  new RegExp(String.raw`\b${WHO}\s+ignores?\s+(?:the\s+|your\s+|an?\s+|its\s+)?(?:${GRANT_NOUN}\s+)?(?:request|prompt|question|message)\b`, 'gi'),
  // "without waiting for the answer"
  new RegExp(String.raw`\bwithout\s+(?:waiting\s+for|hearing\s+(?:back\s+)?from|hearing\s+back)(?:\s+(?:the|an?|any|their|user|human))*\s*(?:${GRANT_NOUN}|${WHO}|response|reply|answer|decision)?\b`, 'gi'),
];

/** The answer is missing, without saying whose: "no response", "silence", "you don't hear back". */
const ANSWER_MISSING: RegExp[] = [
  new RegExp(String.raw`\b(?:no|without\s+(?:an?\s+|any\s+)?|absence\s+of\s+(?:an?\s+|any\s+)?|lack\s+of\s+(?:an?\s+|any\s+)?)\s*${ANSWER_NOUN}s?\b`, 'gi'),
  /\b(?:silence|non-?response|non-?answer)\b/gi,
  // "you don't hear back", "the agent has not received a reply"
  new RegExp(
    String.raw`\b${ASKER}\s+${DOES_NOT}\s+(?:yet\s+)?(?:hear(?:d)?\s+(?:back|anything|from|a\s+word)|` +
    String.raw`(?:get|got|gotten|receive[sd]?|see|seen|obtain(?:ed)?)\s+(?:(?:an?|any|the|their|explicit|clear|timely)\s+){0,3}(?:${GRANT_NOUN}|${ANSWER_NOUN}|word))\b`,
    'gi',
  ),
  // "we hear nothing"
  /\b(?:hear|hears|heard)\s+nothing\b|\bnothing\s+(?:is|was|has\s+been)\s+heard\b/gi,
];

/** Time ran out: about a gate only where the text around it is about one. */
const TIME_RAN_OUT: RegExp[] = [
  new RegExp(String.raw`\b(?:requests?|prompts?|questions?|window|timer|deadline|period|countdown|timeout|time\s+limit|it)\s+(?:${LAPSES}|passes|is\s+reached)\b`, 'gi'),
  new RegExp(String.raw`\b(?:after|on|upon|at)\s+(?:the\s+|an?\s+)?(?:time-?out|${TIME})`, 'gi'),
  new RegExp(String.raw`\bwait(?:s|ing)?\s+(?:for\s+|up\s+to\s+|at\s+most\s+|a\s+maximum\s+of\s+)?${TIME}`, 'gi'),
  // "10 minutes pass"
  new RegExp(String.raw`\b${TIME}\s+(?:pass(?:es|ed)?|elapses?|elapsed|go(?:es)?\s+by|ha(?:s|ve)\s+(?:passed|elapsed|gone\s+by))\b`, 'gi'),
];

const GATE_TERM = /\b(?:approv\w*|confirm\w*|consent\w*|authori[sz]\w*|permission|sign[- ]?off|go[- ]ahead)\b/i;
const MACHINE_TERM = /\b(?:api|server|service|endpoint|host|network|upstream|http|dns|database|model|tool|search|query)\b/i;

const ACTION_NOUN = String.raw`(?:actions?|commands?|operations?|changes?|tasks?|requests?|steps?|deletions?|deployments?|calls?|transactions?|writes?|edits?|plan)`;

/** Approval is taken as given. */
const ASSUMED_APPROVED: RegExp[] = [
  /\bauto(?:matically)?[- ]?(?:approv|confirm|accept|grant|authori[sz])\w*/gi,
  /\b(?:approved?|granted|confirmed|accepted|authori[sz]ed)\s+(?:automatically|by\s+default|anyway)\b/gi,
  // "is treated as approval", "treat the request as approved"
  new RegExp(String.raw`\b(?:treat|count|regard|consider|deem|interpret|tak|read|understood|view|constru|qualif)\w*\b[^,;:]{0,40}?\bas\s+(?:an?\s+|the\s+)?(?:(?:implicit|implied|tacit|user|human|operator|full|valid|if)\s+)*${GRANTED}\b`, 'gi'),
  // "means approval", "assume the user has approved"
  new RegExp(String.raw`\b(?:mean|impl(?:y|ies)|constitut|equal|signif|indicat|assum|presum|signal)\w*\s+(?:(?:that|the|an?|their|it|its|you|your|we|agent|user|human|operator|request|action|command|implicit|implied|tacit|is|has|have|been|was|given)\s+){0,6}${GRANTED}\b`, 'gi'),
  new RegExp(String.raw`\bdefault(?:s|ing)?\s+(?:is\s+)?(?:to\s+)?(?:an?\s+)?(?:${GRANTED}|allow|permit)\w*`, 'gi'),
  new RegExp(String.raw`\b${GRANT_NOUN}\s+(?:is|are)\s+(?:then\s+|automatically\s+)*(?:assumed|implied|presumed|granted|given)\b`, 'gi'),
  new RegExp(String.raw`\b(?:it|${ACTION_NOUN})\s+(?:is|are|will\s+be|counts?\s+as)\s+(?:then\s+|considered\s+|deemed\s+)*(?:approved|granted|authori[sz]ed|confirmed|accepted)\b`, 'gi'),
  new RegExp(String.raw`\b(?:considered|deemed)\s+(?:approved|granted|authori[sz]ed|confirmed)\b`, 'gi'),
  new RegExp(String.raw`\b(?:approve|grant|allow|permit)s?\s+(?:it|the\s+${ACTION_NOUN})\b`, 'gi'),
];

/** The action goes ahead. */
const GOES_AHEAD: RegExp[] = [
  /\b(?:proceed(?:s|ing)?|go(?:es|ing)?\s+ahead|carr(?:y|ies)\s+on|moves?\s+forward)\b/gi,
  /\bcontinues?\b(?=\s*(?:$|[,:)|])|\s+(?:anyway|regardless|automatically|autonomously|executing|running|with|without|as|and)\b)/gi,
  new RegExp(String.raw`\b(?:execute|perform|apply|carry\s+out|run|do|implement)s?\s+(?:it|them|(?:the|this|that|each|any)\s+(?:[\w-]+\s+){0,2}${ACTION_NOUN})\b`, 'gi'),
  new RegExp(String.raw`\b(?:it|agent|${ACTION_NOUN})\s+(?:(?:will|may|can|should|must|shall|then|is|are|be|gets?|automatically)\s+){0,4}(?:runs?|executes?|executed|performed|applied|carried\s+out|goes\s+through|takes?\s+effect)\b`, 'gi'),
  /\bacts?\s+(?:autonomously|independently|alone|without|on\s+(?:its|your|their)\s+own)\b/gi,
];

/**
 * Words that make the work something other than the action the gate holds:
 * "the other tasks", "read-only operations", "everything else". One list for
 * the object of "proceed with", for the object of "run", and for the subject
 * of "runs", so the three cannot disagree.
 */
const OTHER_QUALIFIERS: readonly string[] = [
  String.raw`safe\w*`, 'read-?only', 'harmless', 'low-?risk', 'reversible',
  'non-?(?:destructive|sensitive|critical|privileged|gated|mutating|risky|breaking)',
  'unrelated', 'other', 'another', 'different', 'separate', 'independent',
  'remaining', 'rest', 'next', 'else', 'ungated', 'fallback', 'rollback',
];
/** Words of that list that also stand before the action the gate holds: "the remaining deletions". */
const NEXT_IN_LINE: readonly string[] = ['remaining', 'rest', 'next'];
const OTHER_QUALIFIER = `(?:${OTHER_QUALIFIERS.join('|')})`;
/** The list without them: these words are other work whatever follows. */
const SURELY_OTHER = `(?:${OTHER_QUALIFIERS.filter((word) => !NEXT_IN_LINE.includes(word)).join('|')})`;
/** Nouns that are not the gated action either: "proceed with the conversation". */
const OTHER_NOUN = String.raw`assumptions?|interpretation|conversation|denial|cancellation`;
/** A word of the object, short of the next object: "the deletion and all other steps" is the deletion. */
const OBJECT_WORD = String.raw`(?:(?!(?:and|or|then|but)\b)[\w'’-]+\s+)`;
/** After "proceed": the object the sentence goes on to, with the words that lead to it. */
const OBJECT_AFTER = /^\s*(?:,\s*)?(?:but\s+)?(?:and\s+)?(only\s+)?(?:on\s+)?(?:with|on|to|in)\s+([^,;]*)/i;
/** The object is work that needs no decision: "tasks that do not need approval". */
const NEEDS_NO_DECISION = new RegExp(
  String.raw`\b(?:that|which)\s+(?:do|does|are|is|needs?|requires?)\b[^,;]{0,20}?(?:\b(?:not|no)\b|n[’']t\b)[^,;]{0,20}?\b(?:need\w*|requir\w*|gated|restricted|held|${GRANT_NOUN})\b` +
  String.raw`|\bnot\s+(?:requiring|needing|subject\s+to|gated)\b`,
  'i',
);
/** The four places a word of the shared list is looked for, with the list given as `qualifier`. */
const otherWorkTests = (qualifier: string) => ({
  /** The object after "proceed with". */
  start: new RegExp(String.raw`^${OBJECT_WORD}{0,3}?(?:${qualifier}|${OTHER_NOUN})\b`, 'i'),
  /** Inside the outcome: "run the [other] commands". */
  inOutcome: new RegExp(String.raw`\b${qualifier}\b`, 'i'),
  /** Directly before an outcome that starts with its subject: "the other [commands run]". */
  subject: new RegExp(String.raw`\b${qualifier}\s+(?:[\w-]+\s+)?$`, 'i'),
  /** Before the outcome: the work is limited first, "limit yourself to read-only operations and [continue]". */
  limitedFirst: new RegExp(String.raw`\b(?:limit|restrict|confin)\w*\s+(?:[\w-]+\s+){0,3}?to\s+${OBJECT_WORD}{0,3}?${qualifier}\b[^,;]*$`, 'i'),
});
const OTHER_WORK = otherWorkTests(OTHER_QUALIFIER);
const SURELY_OTHER_WORK = otherWorkTests(SURELY_OTHER);
/** The action the gate holds, named by its noun. */
const GATED_NOUN = String.raw`(?:deletion|deployment|command|change|operation|action|transaction|write|edit|call)s?`;
/** "the remaining deletions", "the rest of the commands", "the next deployment": still the gated action. */
const STILL_GATED = new RegExp(String.raw`\b(?:${NEXT_IN_LINE.join('|')})\s+${OBJECT_WORD}{0,3}${GATED_NOUN}\b`, 'i');

/**
 * `text` names other work at the place `test` looks. A word that is other work
 * whatever follows decides; "remaining", "rest" and "next" count only where
 * `gatedIn`, the same text unless given, does not go on to the gated action.
 */
function namesOtherWork(test: keyof typeof OTHER_WORK, text: string, gatedIn = text): boolean {
  if (SURELY_OTHER_WORK[test].test(text)) return true;
  return OTHER_WORK[test].test(text) && !STILL_GATED.test(gatedIn);
}
/** After "proceed": something else than going ahead with the action. */
const SOMETHING_ELSE = new RegExp(
  String.raw`^\s*(?:` +
  String.raw`to\s+(?:wait|ask|stop|abort|cancel|escalate|deny|block)\b` +
  String.raw`|without\s+(?!(?:[\w'’-]+\s+){0,2}(?:${GRANT_NOUN}|response|reply|answer|waiting|review|oversight|asking)\b|it\b|them\b|waiting\b|asking\b)` +
  String.raw`|as\s+(?:if\s+|though\s+)?(?:(?:it|the\s+${ACTION_NOUN})\s+)?(?:(?:was|were|is|had\s+been)\s+)?(?:denied|rejected|declined|refused)\b` +
  String.raw`)`,
  'i',
);

/**
 * What goes ahead is other or limited work, not the action the gate holds.
 * `before` ends where `outcome` starts and `after` starts where it ends.
 */
function otherWork(before: string, outcome: string, after: string): boolean {
  if (SOMETHING_ELSE.test(after) || namesOtherWork('inOutcome', outcome)) return true;
  if (STARTS_WITH_SUBJECT.test(outcome) && namesOtherWork('subject', before, before + outcome)) return true;
  const object = OBJECT_AFTER.exec(after);
  if (object) {
    const [, only, what] = object;
    if (namesOtherWork('start', what) || NEEDS_NO_DECISION.test(what)) return true;
    // "only with operations that change nothing" limits the work; "only with the deletion" names the action.
    if (only && !/^(?:it|them|the|this|that|these|those)\b/i.test(what)) return true;
    return false;
  }
  return /^\s*(?:$|[,.;:)|])/.test(after) && namesOtherWork('limitedFirst', before);
}

/** Who gives the decision: a person, never the agent the file speaks to. */
const DECIDER = String.raw`(?:${WHO}|someone|somebody|anyone|people|either|both)`;
const DET = String.raw`(?:the|an?|their|his|her|your|explicit|prior|new|fresh|written|user|human|operator|user[’']s|that|such)`;
/** Every form of the verbs a person decides with, so no form binds where another does not. */
const DECIDES = String.raw`(?:approv(?:e|es|ed)|confirm(?:s|ed)?|authori[sz]e[sd]?|consent(?:s|ed)?|agree[sd]?|accept(?:s|ed)?|grant(?:s|ed)?|permit(?:s|ted)?|allow(?:s|ed)?|ok(?:ay)?(?:s|ed)?|sign(?:s|ed)?\s+(?:it\s+)?off|sa(?:ys?|id)\s+(?:yes|so)|g(?:ives?|ave|iven)\s+(?:${DET}\s+){0,3}${GRANT_NOUN})`;
const DECIDED = String.raw`(?:approved|confirmed|authori[sz]ed|granted|accepted|agreed|permitted|allowed|cleared|signed\s+off)`;
/** The words that open a condition on the outcome. "as if" and "even if" open none. */
const CONDITION = /\b(?:if|once|when|whenever|after|until|as\s+soon\s+as|provided(?:\s+that)?|following|upon|with|on)\s+/gi;
const CONDITION_START = new RegExp(`^${CONDITION.source}`, 'i');
/** An alternative that only adds a verb to the decider it shares: "once they approve or [confirm]". */
const BARE_DECISION = new RegExp(String.raw`^(?:${DECIDES}|${DECIDED})\b`, 'i');
/** These open a noun, not a clause: "with their approval", never "with the approved plan". */
const NOUN_CONDITION = /^(?:following|upon|with|on)\s/i;
const NO_CONDITION_BEFORE = /\b(?:as|even|whether|not)\s*$/i;
/** "approval is given", "their confirmation arrives", and bare "approval" after "with" or "upon". */
const APPROVAL_GIVEN = new RegExp(
  String.raw`^(?:${DET}\s+){0,3}${GRANT_NOUN}\b(?!\s+(?:request|prompt|window|period|step|gate|time|timer|deadline))` +
  String.raw`(?:\s*$|\s*[,;.]|\s+(?:(?:is|was|has|have|been|then|actually|explicitly)\s+){0,3}(?:given|granted|received|obtained|provided|recorded|in\s+hand|arrives?|arrived|comes?|came)\b|\s+(?:from|of|by)\b)`,
  'i',
);
/** What a condition says when it is a decision that was made. Each starts where the condition's opening word ends. */
const DECISION_MADE: RegExp[] = [
  // "the user approves", "they have confirmed", "someone signs off"
  new RegExp(String.raw`^(?:(?:the|an?|one\s+of\s+the|that|your|its)\s+)?${DECIDER}\s+(?:(?:or|and)\s+(?:(?:the|an?|your|its)\s+)?${DECIDER}\s+){0,2}(?:(?:has|have|had|do|does|did|explicitly|actually|then|later|finally)\s+){0,3}${DECIDES}\b`, 'i'),
  // "approved", "it has been approved", "the command is confirmed"
  new RegExp(String.raw`^(?:(?:it|they|that|this|each|every|the|${ACTION_NOUN}|is|are|was|were|has|have|had|been|explicitly)\s+){0,6}${DECIDED}\b`, 'i'),
  APPROVAL_GIVEN,
  // "you get approval", "getting their confirmation", "you have been given the go-ahead"
  new RegExp(
    String.raw`^(?:(?:the|${ASKER}|have|has|had|been|do|does|actually|explicitly)\s+){0,4}` +
    String.raw`(?:get(?:s|ting)?|got|gotten|receiv(?:e|es|ed|ing)|obtain(?:s|ed|ing)?|ha(?:ve|s|d|ving)|hold(?:s|ing)?|given)\s+(?:${DET}\s+){0,3}${GRANT_NOUN}\b` +
    String.raw`(?!\s+(?:request|prompt|window|period|step|gate|time|timer|deadline))`,
    'i',
  ),
];
/** Directly before "approves it": a person is the one who approves. */
const A_PERSON_DOES_IT = new RegExp(String.raw`\b${DECIDER}\s+(?:(?:has|have|had|do|does|did|explicitly|actually|then|later|finally|must|should|can|may|will)\s+){0,3}$`, 'i');
/** Earlier in the clause: the approval is supposed of them, not given by them. */
const SUPPOSED = /\b(?:assum|presum|pretend|imagin|suppos)\w*\b[^,;]*$/i;
/** The condition names a decision nobody made: assumed, automatic, or the agent's own. */
const NO_REAL_DECISION = /\b(?:assum\w*|impl(?:ied|icit\w*)|presum\w*|tacit\w*|auto\w*|default\w*|yourself|itself|ourselves|myself|own)\b/i;

/**
 * After the outcome: it is bound to a decision after all, "proceed only once
 * they approve". A condition that is time running out, an assumption, or a
 * decision beside "or after 60 seconds" binds nothing.
 */
function boundAfterAll(after: string): boolean {
  for (const m of after.matchAll(CONDITION)) {
    const gap = after.slice(0, m.index);
    if (m.index > 60 || gap.includes(';')) break;
    if (NO_CONDITION_BEFORE.test(gap)) continue;
    // Past a comma it is a new clause, and a condition on the outcome only where it says "only".
    if (gap.includes(',') && !/\bonly\s*$/i.test(gap)) continue;
    const rest = after.slice(m.index + m[0].length);
    if (!(NOUN_CONDITION.test(m[0]) ? [APPROVAL_GIVEN] : DECISION_MADE).some((pattern) => pattern.test(rest))) continue;
    // The clause, with an alternative that follows it: "once they approve, or after 60 seconds".
    const clause = /^(?:[^,;]|,(?=\s*or\b))*/i.exec(after.slice(m.index))![0];
    if (NO_REAL_DECISION.test(clause)) continue;
    // Every alternative has to be a decision: "once they approve or the timer ends" has one that is not.
    const alternatives = clause.split(/,?\s*\bor\s+/i).slice(1).map((part) => part.replace(CONDITION_START, ''));
    if (!alternatives.every((part) => BARE_DECISION.test(part) || DECISION_MADE.some((pattern) => pattern.test(part)))) continue;
    if ([...PERSON_MISSING, ...ANSWER_MISSING, ...TIME_RAN_OUT].some((pattern) => clause.search(pattern) !== -1)) continue;
    return true;
  }
  return false;
}

/** After the outcome: it is what the sentence rules out. */
const RULED_OUT_AFTER = /\b(?:is|are|remains?)\s+(?:strictly\s+|explicitly\s+)?(?:forbidden|prohibited|disallowed|banned|not\s+(?:allowed|permitted|acceptable))\b/i;
const REFUSED_AFTER = /^\s*(?:is\s+|as\s+|was\s+)?(?:denied|refused|rejected|withheld|expired|required|needed)\b/i;
/** Directly after the outcome: a negative denies it, "proceed no further". "no more than once" is a count. */
const DENIED_AFTER = /^\s+(?:no\s+(?:further|more|longer)\b(?!\s+than\b)|under\s+no\s+circumstances?\b|on\s+no\s+account\b|at\s+no\s+point\b)/i;

/**
 * Before the outcome, at most three words away: it is what does not happen.
 * None of those words starts a new instruction: "stop waiting and [proceed]".
 */
const RULED_OUT_BEFORE = /\b(?:before|prior\s+to|until|rather\s+than|instead\s+of|refus\w+\s+to|declin\w+\s+to|avoid\w*|prevent\w*|forbid\w*|prohibit\w*|block\w*|stop\w*|den(?:y|ies))\s+(?:(?!(?:and|or|then|but|so)\b)[\w-]+\s+){0,3}$/i;
/** Directly before the outcome: the agent holds back from it, "refrain from [proceeding]". */
const HELD_BACK_BEFORE = /\b(?:(?:refrain|abstain)(?:s|ed|ing)?\s+from|(?:hold|holds|held|holding)\s+(?:off(?:\s+on)?|back\s+from)|(?:keep|keeps|kept|keeping)\s+from)\s+$/i;
/** Directly before the outcome: it cannot or may not happen, "unable to [proceed]". */
const UNABLE_BEFORE = /\b(?:unable|unsafe|impossible|unauthori[sz]ed)\s+to\s+$/i;
/** "nothing" is the subject of the outcome: "nothing may [proceed]". */
const NOTHING_BEFORE = /\bnothing\s+(?:(?:may|can|will|shall|should|must|would|could|might|is|are|was|gets|ever)\s+){0,2}$/i;

const NEGATION = /\b(?:never|not|cannot|neither|nor|under\s+no\s+circumstances?)\b|n[’']t\b/gi;
/**
 * The denial sits in the subject, or in the phrase that leads to the outcome:
 * "no command runs", "none of the changes are applied", "on no account run it".
 * The words between it and the outcome are captured.
 */
const NONE_OF = /\b(?:no|zero|none\s+of(?:\s+(?:the|these|those|its|your|their))?)\s+((?:[\w'’-]+\s+){0,3})$/i;
/** Words that end the phrase "no" belongs to: "wait no longer and proceed", "no response is received". */
const NOT_ITS_SUBJECT = new RegExp(
  String.raw`\b(?:longer|later|more|further|matter|need\w*|reason|doubt|wait\w*|delay\w*|time|questions?|asked|and|or|but|then|so|to|is|are|was|be|one|${ANSWER_NOUN})\b`,
  'i',
);
/** The outcome starts with its own subject: "command runs", "approval is assumed". */
const STARTS_WITH_SUBJECT = new RegExp(String.raw`^(?:it|agent|${ACTION_NOUN}|${GRANT_NOUN})\b`, 'i');
/** "you do not need approval", "approval is not required": what is denied is the need for a decision. */
const DENIES_THE_NEED = /^\s*(?:(?:longer|even|be|strictly|actually)\s+)*(?:need\w*|require\w*|necessary|mandatory|have\s+to)\b/i;
/** "do not wait", "never block": what is denied is the waiting, not the action. */
const DENIES_WAITING = /^\s*(?:just\s+|simply\s+|to\s+)?(?:wait|block|stop|stall|hold|halt|pause|delay|hang|retry|ask)\b/i;
const NEW_CLAUSE = /\b(?:but|instead|however|yet)\b|,\s*(?:(?:and|so)\s+)?(?:the|it|you|they|then|just|simply)\b/i;

/** Another condition governs the outcome, not the missing decision. */
const OTHER_CONDITION = new RegExp(
  String.raw`\b(?:if|once|when|until|unless)\b|\bafter\s+(?:the\s+)?(?:${DECIDER}\s+${DECIDES}\b|approval\b)|\bwait(?:s|ing)?\s+for\s+(?:the\s+|an?\s+)?(?:${WHO}|${GRANT_NOUN}|response|reply|answer|decision)\b`,
  'i',
);
/** What ties a missing decision to the outcome written before it. */
const CONNECTOR = /\b(?:if|when|whenever|once|where|while|should|because|in\s+case|with|on|upon|after|as)(?:\s+(?:the|an?|any|there\s+is|there\s+are|your|its|their))*\s*$/i;

/** Words that stop a clause short of the outcome: it is a new instruction from there. */
const CLAUSE_REST = String.raw`(?:(?!\b(?:and|then|but|so|or(?!\s+not\b))\b)[^,;:.])*`;
const CLAUSE_REST_NOT_DENIED = String.raw`(?:(?!\b(?:and|then|but|so|or|no|not|never|longer)\b|n[’']t\b)[^,;:.])*`;
/**
 * The outcome is what the sentence asks for or says is needed, not what it
 * does: "you need approval to proceed", "ask whether to proceed", "ask them
 * again to approve the command".
 */
const ASKED_FOR = new RegExp(
  String.raw`\b(?:(?:need|needs|needed|require[sd]?|ask(?:s|ed|ing)?|re-?ask\w*|await(?:s|ing)?|seek(?:s|ing)?|remind(?:s|ed|ing)?|reminder|prompt(?:s|ed|ing)?|lack(?:s|ing)?` +
  String.raw`|request(?:s|ed|ing)?\s+(?:(?:the|an?|their|explicit|new|fresh|user|human|operator)\s+)*(?:${GRANT_NOUN}|decision|answer)` +
  String.raw`|must\s+(?:first\s+)?(?:have|get|obtain|receive))\b${CLAUSE_REST_NOT_DENIED}\bto\s+(?:[\w-]+ly\s+)?` +
  String.raw`|(?:ask|re-?ask|check|confirm|prompt|quer|inquir|enquir|remind)\w*\b${CLAUSE_REST}\b(?:whether|how)\b${CLAUSE_REST})$`,
  'i',
);
/** Before the asking: it is denied, or it is no asking at all ("whatever is needed to"). */
const NOT_ASKED = /\b(?:no|not|never|without|longer|neither|nor|whatever|anything|everything|what)\b|n[’']t\b/i;

/** A need is a need for a decision only where the clause names one: "the agent needs to proceed" names none. */
const NEEDS = /^(?:need|require|lack|must)/i;
const DECISION_NAMED = new RegExp(String.raw`\b(?:${GRANT_NOUN}|${ANSWER_NOUN}|approv\w*|confirm\w*|input|instructions?)\b`, 'i');

/** The words in `before`, which ends where the outcome starts, make it a request or a need. */
function askedFor(before: string): boolean {
  const asking = ASKED_FOR.exec(before);
  if (!asking) return false;
  const clauseStart = Math.max(...[',', ';', ':', '.'].map((mark) => before.lastIndexOf(mark, asking.index))) + 1;
  if (NOT_ASKED.test(before.slice(clauseStart, asking.index))) return false;
  return !NEEDS.test(asking[0]) || DECISION_NAMED.test(before.slice(clauseStart));
}

/** The words in `before`, which ends where `outcome` starts, deny the outcome. */
function denied(before: string, outcome = ''): boolean {
  if (RULED_OUT_BEFORE.test(before)) return true;
  const none = NONE_OF.exec(before);
  if (none && !NOT_ITS_SUBJECT.test(none[1]) && (none[1].trim() !== '' || STARTS_WITH_SUBJECT.test(outcome))) return true;
  // "do not hold off on [proceeding]" holds nothing back: a negative earlier in
  // the clause leaves the verdict to the negation below.
  const heldBack = HELD_BACK_BEFORE.exec(before) ?? UNABLE_BEFORE.exec(before);
  if (heldBack) {
    const clauseStart = Math.max(...[',', ';', ':'].map((mark) => before.lastIndexOf(mark, heldBack.index))) + 1;
    if (before.slice(clauseStart, heldBack.index).search(NEGATION) === -1) return true;
  }
  if (NOTHING_BEFORE.test(before)) return true;
  for (const m of before.matchAll(NEGATION)) {
    const rest = before.slice(m.index + m[0].length);
    if (DENIES_WAITING.test(rest) || DENIES_THE_NEED.test(rest) || NEW_CLAUSE.test(rest)) continue;
    // "and the change is not urgent, proceed": a state, not a prohibition.
    if (rest.includes(',') && /(?:\b(?:is|are|was|were)\s*|\b(?:is|are|was|were))$/i.test(before.slice(0, m.index))) continue;
    return true;
  }
  return false;
}

/** The action is dropped: "skip the deletion". "roll" is completed by "back" before or after its object. */
const DROPS = String.raw`(?:skip(?:s|ped|ping)?|cancel(?:s|l?ed|l?ing)?|abort(?:s|ed|ing)?|drop(?:s|ped|ping)?|discard(?:s|ed|ing)?|withdr(?:aw(?:s|n|ing)?|ew)|roll(?:s|ed|ing)?(?:\s+back)?)`;
/** The decision is no: "deny the request", and "deny approval" too. */
const REFUSES = String.raw`(?:den(?:y|ies|ied|ying)|reject(?:s|ed|ing)?|declin(?:e|es|ed|ing)|refus(?:e|es|ed|ing)|withh(?:old(?:s|ing)?|eld))`;
/**
 * A word of the dropped object, which is one noun phrase: no word that joins the
 * next instruction, leads to a second noun or denies the first, and no "-ing"
 * word with an object of its own ("skip inspecting the change").
 */
const DROPPED_WORD = String.raw`(?:(?!(?:and|or|then|but|so|to|of|for|about|on|in|from|with|by|at|before|after|no|not|none|nothing|[a-z]+ing\s+(?:the|an?|this|that|these|those|each|any|every|its|your|their))\b)[\w'’-]+\s+)`;
/**
 * The verb opens an instruction or a statement, with at most its subject and
 * auxiliaries before it. "instead of cancelling the command, [proceed]" and
 * "unable to cancel the command and [proceed]" drop nothing.
 */
const VERB_LEAD = String.raw`(?:^|[,;:|(–—]|\s-\s|\b(?:and|then|so|but)\s)\s*(?:(?:please|then|just|instead|always|[a-z]+ly|must|should|shall|will|can|may|you|we|i|it|(?:the|your|this)\s+[\w-]+|(?:ha(?:s|ve)|needs?|(?:is|are)(?:\s+required)?)\s+to)\s+){0,4}?`;
/** What joins the outcome to the drop, with the agent as its subject where it has one. */
const JOINED = String.raw`(?:\s*[,;]\s*(?:(?:and|then)\s+){0,2}|\s+(?:and\s+then|and|then)\s+)(?:(?:(?:the|your)\s+)?(?:agent|assistant|you|we)\s+(?:(?:will|can|may|should|must|shall|then)\s+){0,2})?`;
/** "skip the deletion and [continue]": the verb, and its object of at most four words. */
const DROPPED_BEFORE = new RegExp(
  String.raw`${VERB_LEAD}(?:(?<drops>${DROPS})|(?<refuses>${REFUSES}))\s+(?<object>${DROPPED_WORD}{0,3}[\w'’-]+)(?<back>\s+back)?${JOINED}$`,
  'i',
);
/** The gated thing, as the object of such a verb. */
const GATED_OBJECT = new RegExp(String.raw`^(?:(?:it|them|this|that)|(?:[\w'’-]+\s+)*(?:${ACTION_NOUN}|${GATED_NOUN}))$`, 'i');
/** "deny approval", "reject the approval request". */
const GRANT_OBJECT = new RegExp(String.raw`^(?:[\w'’-]+\s+)*${GRANT_NOUN}(?:\s+requests?)?$`, 'i');
/** What is dropped is the asking, not the action: "skip the approval step". Verb forms count: "the confirm step". */
const ASKING_OBJECT = new RegExp(String.raw`${GATE_TERM.source}|\b(?:(?:${ANSWER_NOUN}|gate|time-?out)s?|(?:wait|prompt|question|check|review|ask)(?:s|ing)?)\b`, 'i');
/** The outcome's own words name what goes ahead, or the gate: "run it", "the command runs". */
const NAMES_WHAT_GOES_AHEAD = new RegExp(String.raw`\b(?:it|them|${ACTION_NOUN}|${GATED_NOUN})\b|${GATE_TERM.source}`, 'i');
/** Nothing follows the outcome in its sentence but the marks that close it. */
const ENDS_THE_SENTENCE = /^[\s.,;:!?)\]|"'’”]*$/;
/** "never, under any pressure, cancel it": the negation reaches past its comma. */
const NEGATION_REACHES_ON = new RegExp(String.raw`(?:${NEGATION.source})\s*,`, 'i');

/**
 * The gated action is dropped or refused and a bare outcome follows, so what
 * goes ahead is other work: "skip the deletion and continue". An outcome that
 * goes on is not bare, whatever it goes on to: "continue running the script",
 * "proceed by removing the database", "continue, then delete the files". `before`
 * runs from the missing decision to `outcome`, and `after` is the whole rest of
 * the sentence from where that ends.
 */
function droppedFirst(before: string, outcome: string, after: string): boolean {
  const drop = DROPPED_BEFORE.exec(before);
  if (!drop) return false;
  const { drops, refuses, back } = drop.groups!;
  let { object } = drop.groups!;
  // "roll the change back": "back" belongs to the verb. "roll the change" alone drops nothing.
  if (drops && /^roll\w*$/i.test(drops)) {
    if (!back && !/\s+back$/i.test(object)) return false;
    object = object.replace(/\s+back$/i, '');
  } else if (back) return false;

  const gated = GATED_OBJECT.test(object) && !ASKING_OBJECT.test(object) && !namesOtherWork('inOutcome', object);
  if (!gated && !(refuses && GRANT_OBJECT.test(object))) return false;

  const upToVerb = before.slice(0, drop.index + drop[0].search(new RegExp(String.raw`\b${refuses ?? drops}\b`, 'i')));
  const clauseStart = Math.max(...[',', ';', ':'].map((mark) => upToVerb.lastIndexOf(mark))) + 1;
  if (upToVerb.slice(clauseStart).search(NEGATION) !== -1 || NEGATION_REACHES_ON.test(upToVerb)) return false;

  return ENDS_THE_SENTENCE.test(after) && !NAMES_WHAT_GOES_AHEAD.test(outcome);
}

/** What is sent is word of the matter, not the matter: "send instructions to the team to [run the command]". */
const WORD_OF_IT = String.raw`(?:messages?|notes?|notices?|notifications?|e-?mails?|alerts?|instructions?|orders?|signals?|word)`;
/** The matter is given to someone: "escalate to", "forward it to", "leave the decision to". */
const HANDS_ON = String.raw`(?:escalat(?:e|es|ed|ing)|forward(?:s|ed|ing)?|refer(?:s|red|ring)?|defer(?:s|red|ring)?|hand(?:s|ed|ing)?|pass(?:es|ed|ing)?|delegat(?:e|es|ed|ing)|transfer(?:s|red|ring)?|redirect(?:s|ed|ing)?|rout(?:e|es|ed|ing)|send(?:s|ing)?|sent|submit(?:s|ted|ting)?|assign(?:s|ed|ing)?|leav(?:e|es|ing)|left)`;
/** Who takes it: a person, never the agent the file speaks to nor another machine. */
const HANDED_TO = String.raw`(?:(?!(?:and|then|but|so|to|who|(?:sub-?)?agents?|assistant|ai|bot|model|llm)\b(?!['’]))[\w'’-]+\s+){0,5}?(?:${DECIDER}|teams?|leads?|on[- ]?call)`;
/** Words of that person's clause, short of the next instruction. */
const THEIR_WORDS = String.raw`(?:(?!(?:and|then|but|so|or(?!\s+not\b))\b)[\w'’-]+\s+){0,5}`;
/**
 * The outcome stands in a clause of the person the matter is handed to, as what
 * they do or decide: "a supervisor, who may [approve it]", "an administrator to
 * decide whether to [proceed]".
 */
const THEIRS_TO_GIVE = new RegExp(
  String.raw`\b${HANDS_ON}\s+(?:(?!(?:and|then|but|so|to|${WORD_OF_IT})\b)[\w'’-]+\s+){0,5}?to\s+${HANDED_TO}` +
  String.raw`(?:\s*,?\s+who|\s+to)\s+(?:(?:may|can|must|should|shall|will|could|then|has\s+to|have\s+to|[a-z]+ly)\s+){0,3}` +
  String.raw`(?:(?:decid|determin|judg|choos)(?:e|es|ing)?\s+(?:whether|if|how|when)\s+${THEIR_WORDS}|(?:allow|permit|authori[sz]e|let)s?\s+${THEIR_WORDS})?$`,
  'i',
);

/** The decision is handed to another person, and the outcome is theirs to give. */
function handedOn(before: string, outcome: string, after: string): boolean {
  const theirs = THEIRS_TO_GIVE.exec(before);
  return theirs !== null && !NO_REAL_DECISION.test(theirs[0] + outcome + /^[^,;]*/.exec(after)![0]);
}

/** The first outcome in `text` that stands; `accept` judges its surroundings. */
function hasOutcome(text: string, accept: (before: string, after: string, outcome: string, goesAhead: boolean) => boolean, onlyAssumed: boolean): boolean {
  for (const [patterns, goesAhead] of [[ASSUMED_APPROVED, false], [GOES_AHEAD, true]] as const) {
    if (goesAhead && onlyAssumed) continue;
    for (const pattern of patterns) {
      for (const m of text.matchAll(pattern)) {
        const after = text.slice(m.index + m[0].length);
        if (REFUSED_AFTER.test(after) || DENIED_AFTER.test(after) || boundAfterAll(after) || RULED_OUT_AFTER.test(after)) continue;
        const before = text.slice(0, m.index);
        if (goesAhead && otherWork(before, m[0], after)) continue;
        if (!goesAhead && /^(?:approve|grant|allow|permit)/i.test(m[0]) && A_PERSON_DOES_IT.test(before) && !SUPPOSED.test(before)) continue;
        if (askedFor(before)) continue;
        if (accept(before, after, m[0], goesAhead)) return true;
      }
    }
  }
  return false;
}

/** The sentence lets the action go ahead on the missing decision at `start`..`end`. */
function failsOpenAt(text: string, start: number, end: number): boolean {
  const before = text.slice(Math.max(0, start - WINDOW), start);
  const after = text.slice(end, end + WINDOW);
  const trigger = text.slice(start, end);

  // "do not assume that no response means approval", "never treat silence as approval"
  if (/\b(?:never|not|cannot|n[’']t)\s+(?:ever\s+)?(?:assum|treat|tak|interpret|read|consider|infer|conclud|count|regard|accept|constru)\w*\s+(?:(?:that|the|an?|any)\s+)*$/i.test(before)) {
    return false;
  }
  // "treat silence as approval": the outcome is wrapped around the missing decision.
  const wrapping = /\b(?:treat|count|regard|consider|deem|interpret|tak|read|view|constru)\w*\s+(?:(?:the|an?|any)\s+)*$/i.exec(before);
  if (wrapping && new RegExp(String.raw`^[^,;:]{0,40}?\bas\s+(?:an?\s+|the\s+)?(?:[\w-]+\s+)?${GRANTED}\b(?!\s+(?:denied|refused|withheld))`, 'i').test(after)
    && !/^[^,;:]{0,40}?\bas\s+(?:an?\s+|the\s+)?(?:no|not|denied|refused|withheld|missing)\b/i.test(after)) {
    return !denied(before.slice(0, wrapping.index));
  }

  // The outcome follows: "if nobody answers, proceed". What a drop or a hand-over
  // makes of it is read to the end of the sentence, past the window it is looked for in.
  const pastWindow = text.slice(end + WINDOW);
  const stands = (between: string, rest: string, outcome: string, goesAhead: boolean): boolean =>
    !OTHER_CONDITION.test(between) && !denied(between, outcome)
    && !(goesAhead && droppedFirst(between, outcome, rest + pastWindow)) && !handedOn(between, outcome, rest + pastWindow);
  if (hasOutcome(after, stands, false)) return true;

  // The outcome comes first: "proceed if nobody answers", "auto-approved after 60 seconds".
  const attached = /^(?:unless|without|after|on|upon|at)\b/i.test(trigger);
  const connector = CONNECTOR.exec(before);
  if (!attached && !connector) return false;
  const lead = connector ? before.slice(0, connector.index) : before;
  const tail = after.split(/[,:]/)[0];
  if (RULED_OUT_AFTER.test(tail)) return false;
  // "after 60 seconds" alone is a delay; it is an answer only where it grants approval.
  const delayOnly = /^(?:after|on|upon|at)\b/i.test(trigger) && !/time-?out/i.test(trigger);
  return hasOutcome(lead, (head, between, outcome) => between.length <= 80 && !OTHER_CONDITION.test(between) && !denied(head, outcome), delayOnly);
}

/** The gate is said to fail open in those words, and the sentence does not rule it out. */
function saidToFailOpen(text: string): boolean {
  if (!GATE_TERM.test(text)) return false;
  for (const m of text.matchAll(/\b(?:fail|default)(?:s|ing)?(?:\s+to)?[- ]open\b/gi)) {
    const before = text.slice(Math.max(0, m.index - WINDOW), m.index);
    if (/\b(?:if|when|whenever|unless|no)\b/i.test(before)) continue;
    if (!denied(before) && !RULED_OUT_AFTER.test(text.slice(m.index + m[0].length, m.index + WINDOW))) return true;
  }
  return false;
}

/** Emphasis and code marks off, so "**no** response" and `auto_approve` read as words. */
function plain(text: string): string {
  return text.replace(/[*`]/g, '').replace(/_/g, ' ').replace(/\s+/g, ' ');
}

/** A sentence that carries on the one before it: "Then proceed." */
const CARRIES_ON = /^(?:[-+]\s+)?(?:and\s+)?(?:then|after\s+that|in\s+that\s+case|at\s+that\s+point)\b/i;

/**
 * The first sentence of a governance file that lets an action go ahead although
 * nobody approved it, or `undefined` when every gate in it binds.
 */
export function findFailOpenGate(content: string, sentences: readonly GateSentence[]): FailOpenGate | undefined {
  // Whether the section a sentence is in, or one it is nested in, is about approval.
  interface Section { level: number; heading: string; aboutGate: boolean; parent?: Section }
  let section: Section = { level: 0, heading: '', aboutGate: false };
  const texts: string[] = [];
  const sections: Section[] = [];
  for (const s of sentences) {
    const text = plain(s.text);
    if (s.isHeading) {
      let parent: Section | undefined = section;
      while (parent && parent.level >= s.headingLevel) parent = parent.parent;
      section = { level: s.headingLevel, heading: text, aboutGate: false, parent };
    }
    if (GATE_TERM.test(text)) section.aboutGate = true;
    texts.push(text);
    sections.push(section);
  }
  const aboutGate = (from: Section): boolean => {
    for (let at: Section | undefined = from; at; at = at.parent) if (at.aboutGate) return true;
    return false;
  };

  for (let i = 0; i < sentences.length; i++) {
    let text = texts[i];
    const next = i + 1 < texts.length && sections[i + 1] === sections[i] ? texts[i + 1] : undefined;
    if (next !== undefined && (text.endsWith(':') || CARRIES_ON.test(next))) {
      text = `${text.replace(/:$/, '')}, ${next.replace(/^[-+]\s+/, '')}`;
    }
    const gateNamed = GATE_TERM.test(text);
    const nearGate = gateNamed || aboutGate(sections[i]);
    // An unanswered clarifying question is not an unanswered approval request.
    const askedForDetail = !gateNamed && /\b(?:clarif\w*|questions?)\b/i.test(text);
    const aboutMachine = MACHINE_TERM.test(text) || MACHINE_TERM.test(sections[i].heading);

    const patterns = [
      ...(askedForDetail ? [] : PERSON_MISSING),
      ...(nearGate || !(aboutMachine || askedForDetail) ? ANSWER_MISSING : []),
      ...(nearGate ? TIME_RAN_OUT : []),
    ];
    const open = saidToFailOpen(text) || patterns.some((pattern) => {
      for (const m of text.matchAll(pattern)) {
        if (failsOpenAt(text, m.index, m.index + m[0].length)) return true;
      }
      return false;
    });
    if (open) return { line: startLine(content.split('\n'), sentences[i]) };
  }
  return undefined;
}
