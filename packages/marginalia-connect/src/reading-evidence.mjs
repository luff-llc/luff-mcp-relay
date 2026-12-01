// Portable summaries exclude book IDs, titles, creator names, member names and pairing data.
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';

const bytes = obj => Buffer.from(JSON.stringify(obj, null, 2) + '\n');
export const readingDigest = data => createHash('sha256').update(data).digest('hex');
const actor = member => member ? 'home-member-' + readingDigest(member) : 'unknown';
const hex = /^[0-9a-f]{64}$/;

export function writeReceipt(file, stageBytes, member, result, save) {
  const receipt = { format: 'ligature.reading-receipt/v1', stageSha256: readingDigest(stageBytes),
    account: member.account, member: member.member, requestId: result.requestId, effect: result.effect,
    published: result.published, operation: result.result.operation ?? null, proposal: result.result.proposal ?? null,
    at: new Date().toISOString() };
  save(file, receipt);
}

function attribution(member) {
  return { principal: actor(member), author: { kind: 'automation', id: 'ligature-reading' },
    source: { system: 'ligature-home', account: actor(member) }, harness: 'marginalia-connect', model: 'unknown' };
}

function writeBundle(dir, files) {
  if (existsSync(dir)) throw new Error('Choose a new evidence directory.');
  const parent = dirname(dir);
  mkdirSync(parent, { recursive: true });
  const temp = mkdtempSync(join(parent, '.reading-evidence-'));
  try {
    for (const [name, data] of Object.entries(files)) {
      const path = join(temp, name);
      mkdirSync(dirname(path), { recursive: true });
      writeFileSync(path, data, { mode: 0o600 });
    }
    renameSync(temp, dir);
  } finally { rmSync(temp, { recursive: true, force: true }); }
}

export async function observeReading(stageFile, options, readMemberBook) {
  const { repository, revision, receipt: receiptFile, 'out-dir': dir } = options;
  if (Object.keys(options).some(k => !['repository','revision','receipt','out-dir'].includes(k))
      || ![repository, revision, receiptFile, dir].every(s => typeof s === 'string' && s.length)
      || !/^https:\/\/github\.com\/[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(repository)
      || new URL(repository).href !== repository || !/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/.test(revision)) {
    throw new Error('Supply --receipt FILE --out-dir DIR --repository https://github.com/OWNER/REPO --revision FULL_COMMIT.');
  }
  const stageBytes = readFileSync(stageFile), receiptBytes = readFileSync(receiptFile);
  const stage = JSON.parse(stageBytes), receipt = JSON.parse(receiptBytes);
  const written = receipt?.effect === 'written';
  const op = written ? receipt?.operation : receipt?.proposal;
  if (stage?.format !== 'ligature.reading-intent/v1' || receipt?.format !== 'ligature.reading-receipt/v1'
      || !hex.test(stage.account) || typeof stage.member !== 'string' || !stage.member
      || receipt.account !== stage.account || receipt.member !== stage.member || receipt.requestId !== stage.requestId
      || receipt.stageSha256 !== readingDigest(stageBytes) || !['written','proposed'].includes(receipt.effect)
      || !['add','edit','plan'].includes(stage.action) || typeof stage.arguments?.id !== 'string' || !stage.arguments.id
      || typeof op !== 'string' || !op || typeof receipt.published !== 'boolean'
      || typeof receipt.at !== 'string' || !Number.isFinite(Date.parse(receipt.at))) {
    throw new Error('The Home receipt and intent do not identify the same reading action.');
  }
  const fields = (stage.action === 'plan' ? ['status'] : ['title', 'creator']).filter(k => Object.hasOwn(stage.arguments, k));
  if (!fields.length || !fields.every(k => typeof stage.arguments[k] === 'string')) throw new Error('Reading intent has no comparable fields.');
  const checkedAt = new Date().toISOString();
  let member, readRevision = null, matches = null;
  let outcome = 'not-run', reason = !written ? 'proposal-awaits-decision' : 'write-not-published';
  if (written && receipt.published) {
    try {
      const response = await readMemberBook(stage, home => { member = home.member; });
      const detail = response.result?.value;
      if (typeof response.result?.revision !== 'string' || !detail?.book || !detail.heads) throw new Error('invalid_read');
      readRevision = readingDigest(response.result.revision);
      const head = stage.action === 'plan' ? detail.heads.plan : detail.heads.metadata;
      matches = { item: detail.book.id === stage.arguments.id, head: head === op, fields: {} };
      for (const k of fields) matches.fields[k] = (k === 'status' ? detail.currentReading?.status : detail.book[k]) === stage.arguments[k];
      outcome = matches.item && matches.head && Object.values(matches.fields).every(Boolean) ? 'passed' : 'failed';
      reason = outcome === 'passed' ? 'current-head-and-fields-match' : 'current-head-or-fields-differ';
    } catch (error) {
      // The read path may carry book data in a diagnostic. Only retain known result codes.
      const code = error.reason ?? error.code;
      const known = ['outOfScope', 'wrong_account', 'same_member', 'notFound', 'deleted', 'transport',
        'rateLimited', 'device_offline', 'unauthorized', 'member_unavailable', 'unavailable'];
      reason = known.includes(code) ? code : 'read-unavailable';
      if (reason === 'notFound' || reason === 'deleted') outcome = 'failed';
    }
  }

  const common = { repository, commit: revision, version: 1 };
  const statement = 'A second Home member can read the staged fields at the published reading operation head.';
  const claimBase = { ...common, record: 'claim', at: new Date(receipt.at).toISOString().slice(0, 10),
    attribution: attribution(stage.member), statement, units: [{ id: 'visible', statement }] };
  const claimId = 'home.reading.' + readingDigest(bytes([claimBase, readingDigest(receiptBytes)]));
  const claim = { ...claimBase, id: claimId };
  const observation = { format: 'ligature.reading-observation/v1', source: { repository, revision }, checkedAt,
    stageSha256: receipt.stageSha256, receiptSha256: readingDigest(receiptBytes), effect: receipt.effect,
    published: receipt.published, operationSha256: readingDigest(op), readRevisionSha256: readRevision,
    writer: actor(stage.member), reader: actor(member), matches, reason, outcome };
  const artifact = bytes(observation);
  const ref = { kind: 'file', ref: 'observation.json', sha256: readingDigest(artifact) };
  const step = outcome === 'not-run' ? { method: 'inspection', outcome, reason }
    : { method: 'inspection', outcome, evidence: [ref] };
  const check = { ...common, record: 'check', id: claimId + '.' + ref.sha256, claim: claimId,
    at: checkedAt.slice(0, 10), attribution: attribution(member), environment: { os: process.platform },
    units: [{ unit: 'visible', outcome, steps: [step], evidence: [ref] }] };
  const bundle = { format: 'typeset-project/v1', source: { repository, revision, url: repository + '/commit/' + revision },
    claims: [claim], checks: [check], requests: [], decisions: [], publications: [],
    assessments: { [check.id]: { units: { visible: outcome }, outcome, independent: false, verifies: false } },
    warnings: ['Repository revision is supplied by the exporter. The same client authors both records; a distinct Home member is an observed credential boundary.'] };
  writeBundle(dir, { 'observation.json': artifact, 'project.json': bytes(bundle),
    ['claims/' + claim.id + '.yaml']: bytes(claim), ['checks/' + check.id + '.yaml']: bytes(check) });
  return { state: outcome === 'passed' ? 'observed' : outcome, reason, project: join(dir, 'project.json') };
}
