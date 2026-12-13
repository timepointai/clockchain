import test from 'node:test';
import assert from 'node:assert/strict';
import * as m from '../js/model.js';
import { json, files } from './fixture.mjs';

const snapshot = await json('snapshot.json');
const [A, B] = (await files('subjects')).filter((f) => !f.includes('.as_of.')).map((f) => f.replace('.json', ''));
const subjectA = await json(`subjects/${A}.json`);

test('hex converts canonical byte arrays and rejects other shapes', () => {
  assert.equal(m.hex([0, 15, 255]), '000fff');
  assert.equal(m.hex('ab'), 'ab');
  assert.throws(() => m.hex({}), TypeError);
  assert.ok(m.isHex32('a'.repeat(64)));
  assert.ok(!m.isHex32('A'.repeat(64)));
  assert.ok(!m.isHex32('a'.repeat(63)));
});

test('asserted time renders the coordinates Rust wrote, and parses back to them', () => {
  // The fixture's coordinates were computed in Rust (tests/fixture.rs) from
  // these calendar days; this is an independent implementation agreeing.
  const byCalendar = new Map(snapshot.revisions.filter((r) => r.asserted_time).map((r) => [m.renderAssertedTime(r.asserted_time), m.hex(r.asserted_time.coordinate)]));
  assert.deepEqual([...byCalendar.keys()].sort(), ['1901-03-04', '1901-03-05', '1902-06-01']);
  for (const [cal, coord] of byCalendar) {
    assert.deepEqual(m.parseAssertedTime(cal), { coordinate: coord, precision: 'day' });
  }
});

test('asserted time handles years, months, BCE years and refuses malformed input', () => {
  for (const t of ['2000', '1999-12', '-0043-03-15', '0000-01-01', '1968-12-09', '2024-02-29']) {
    const p = m.parseAssertedTime(t);
    assert.ok(p, t);
    assert.equal(m.renderAssertedTime(p), t);
  }
  // J2000.0 is noon; midnight 2000-01-01 is 43,200 s before it: sign-flipped
  // top byte, sign-extended whole seconds (-43200 = 0x...ff5740), zero fraction.
  const c = m.parseAssertedTime('2000-01-01').coordinate;
  assert.equal(c, '7f' + 'ff'.repeat(15) + 'ffffffffffff5740' + '00'.repeat(8));
  for (const bad of ['1999-13', '2023-02-29', '-0000', '99', '2000-1-1', '2000-01-01T00', ' 2000']) {
    assert.equal(m.parseAssertedTime(bad), null, bad);
  }
  // A coordinate off midnight, or a precision it does not match, is not rendered.
  const p = m.parseAssertedTime('2000-02-03');
  assert.equal(m.renderAssertedTime({ ...p, precision: 'month' }), null);
  assert.equal(m.renderAssertedTime({ coordinate: p.coordinate.slice(0, -1) + '1', precision: 'day' }), null);
});

test('subject view: claim key, revisions, frontier, events, edges, media', () => {
  const v = m.subjectView(snapshot, A, subjectA);
  assert.equal(v.key.kind, 'printing-and-publishing');
  assert.equal(v.label, 'synthetic/harbour-press');
  assert.equal(v.state, 'resolved');
  assert.equal(v.visibility, 'visible');
  assert.deepEqual(v.frontier, subjectA.frontier);
  assert.equal(v.revisions.length, 2);
  const current = v.revisions.filter((r) => r.current);
  assert.equal(current.length, 1);
  assert.equal(current[0].id, m.hex(subjectA.revision.id));
  assert.equal(current[0].assertedTime.calendar, '1901-03-05');
  const kinds = v.events.map((e) => `${e.kind}:${e.state}`).sort();
  assert.deepEqual(kinds, ['Correction:pending', 'Correction:superseded', 'Delegate:head', 'Genesis:superseded']);
  assert.deepEqual(v.events.find((e) => e.state === 'pending').missing, ['4d'.repeat(32)]);
  assert.deepEqual(v.edges.map((e) => e.relation).sort(), ['disputes', 'influence']);
  assert.equal(v.media.length, 1);
  assert.equal(v.media[0].artifactKind, 'image/png');
  assert.equal(m.subjectView(snapshot, '0'.repeat(64), null), null);
});

test('edges and support views resolve subjects and keep disputes out of support', async () => {
  const edges = m.edgesView(snapshot);
  const influence = edges.find((e) => e.relation === 'influence');
  assert.equal(influence.sourceLabel, 'synthetic/harbour-press');
  assert.equal(influence.targetLabel, 'synthetic/reading-society');
  const s = m.supportView(await json(`support/${A}-${B}.json`), snapshot);
  assert.equal(s.verdict, 'supported');
  assert.deepEqual(s.path.map((e) => e.relation), ['influence']);
  assert.deepEqual(s.reasons.map((r) => r.code), ['excluded_edge:disputes_not_support']);
});

test('causal DAG: parents point to strictly earlier columns, ghosts for missing parents', () => {
  const g = m.dag(snapshot);
  assert.equal(g.nodes.filter((n) => !n.ghost).length, snapshot.rows.length);
  const depth = new Map(g.nodes.map((n) => [n.id, n.depth]));
  for (const l of g.links) assert.ok(depth.get(l.from) > depth.get(l.to), JSON.stringify(l));
  const ghosts = g.nodes.filter((n) => n.ghost);
  assert.deepEqual(ghosts.map((n) => [n.id, n.state]), [['4d'.repeat(32), 'missing']]);
  assert.equal(g.links.filter((l) => l.type === 'pin').length, 4);
  // Positions are unique.
  const cells = new Set(g.nodes.map((n) => `${n.depth}/${n.lane}`));
  assert.equal(cells.size, g.nodes.length);
  // One subject: its events plus the edges pinning it.
  const one = m.dag(snapshot, B);
  assert.deepEqual(one.nodes.filter((n) => !n.ghost).map((n) => n.kind).sort(), ['EdgeAssert', 'EdgeAssert', 'Genesis']);
});

test('a parent cycle in served rows is refused rather than drawn', () => {
  const rows = structuredClone(snapshot.rows.slice(0, 2));
  rows[0].envelope.parents = [rows[1].event];
  rows[1].envelope.parents = [rows[0].event];
  assert.throws(() => m.dag({ ...snapshot, rows }), /cycle/);
});

test('kind view takes ids from the verifier path and labels from the taxonomy', () => {
  const tax = { nodes: [{ id: 'b', label: 'Branch', level: 'branch' }, { id: 'k', label: 'Kind', level: 'species', definition: 'd' }] };
  const v = m.kindView({ kind: 'k', valid: true, current: 'k', lens: 'A', path: ['b', 'k'], taxonomy: 'x' }, tax);
  assert.deepEqual(v.path.map((n) => n.label), ['Branch', 'Kind']);
  assert.equal(v.retired, false);
  assert.deepEqual(m.kindView({ kind: 'r', valid: true, current: 's', lens: 'A', path: ['r'], taxonomy: 'x' }, null).path[0].label, null);
});

test('a deep parent chain is laid out without exhausting the stack', () => {
  const id = (i) => Array.from({ length: 32 }, (_, k) => (k < 4 ? (i >> (8 * (3 - k))) & 255 : 7));
  const rows = Array.from({ length: 50000 }, (_, i) => ({
    event: id(i),
    state: 'superseded',
    reason: '',
    envelope: { subject: id(0), parents: i ? [id(i - 1)] : [], payload: { Correction: {} } },
  }));
  const g = m.dag({ rows });
  assert.equal(g.columns, 50000);
  assert.equal(g.nodes.at(-1).depth, 49999);
});

test('an edge reading without pins is refused, not guessed', () => {
  const e = structuredClone(snapshot.edges[0]);
  e.pins = [];
  assert.throws(() => m.edgeView(e, m.index(snapshot)), /without pins/);
});

test('a page claims prose only when every read is bound and verified', async () => {
  const pass = (...names) => ({ checks: names.map((name) => ({ name, status: 'pass' })) });
  const ok = pass('view_commitment', 'read:subject', 'read:prose');
  const current = m.hex(subjectA.revision.id);
  const proseCurrent = await json(`revisions/${current}/prose.json`);
  const other = snapshot.revisions.map((r) => m.hex(r.id)).find((r) => r !== current && m.hex(snapshot.revisions.find((x) => m.hex(x.id) === r).subject) === A);
  const proseOther = await json(`revisions/${other}/prose.json`);
  const base = { id: A, asOf: null, subjectRead: subjectA, proseRead: proseCurrent };
  assert.deepEqual(m.pageChecks(ok, base), { ok: true, claim: true, problems: [] });
  // Verified prose of an older revision of the same subject is not the claim.
  const older = m.pageChecks(ok, { ...base, proseRead: proseOther });
  assert.equal(older.claim, false);
  assert.match(older.problems.join(), /another revision/);
  // A read for another subject, or another as_of, than the one requested.
  assert.match(m.pageChecks(ok, { ...base, id: B }).problems.join(), /another subject/);
  assert.match(m.pageChecks(ok, { ...base, asOf: 'f'.repeat(64) }).problems.join(), /another as_of/);
  // Any failing snapshot check or read check, or no verifier at all.
  const failing = (name) => ({ checks: ok.checks.map((c) => (c.name === name ? { ...c, status: 'fail' } : c)) });
  for (const name of ['view_commitment', 'read:subject', 'read:prose']) assert.equal(m.pageChecks(failing(name), base).claim, false, name);
  assert.equal(m.pageChecks({ error: 'x' }, base).claim, false);
  // No prose read: nothing is claimed, but the subject read itself can be ok.
  assert.deepEqual(m.pageChecks(ok, { ...base, proseRead: null }), { ok: true, claim: false, problems: [] });
});

test('a refused read is shown with its code and, for a known code, a plain hint', () => {
  const refused = (error, extra = {}) => m.refusalText({ status: 400, json: { error }, ...extra });
  // Every hint keeps the served code and the original sentence in front.
  for (const code of ['invalid_as_of', 'invalid_subject_id', 'invalid_support_query', 'invalid_query', 'no_such_route', 'revision_unknown', 'node_unavailable', 'bad_gateway', 'not_recorded', 'rate_limited']) {
    const t = refused(code);
    assert.ok(t.startsWith(`The read was refused: ${code}. `), code);
    assert.ok(t.length > `The read was refused: ${code}. `.length, code);
  }
  assert.match(refused('invalid_as_of'), /64 lowercase hex characters.*YYYY-MM-DD/);
  assert.match(refused('node_unavailable'), /ledger node is unreachable.*try again/);
  assert.match(refused('no_such_route'), /\/public\/v1/);
  // Retry-After is used only when it is whole seconds.
  assert.match(refused('rate_limited', { retryAfter: '7' }), /Wait 7 seconds, then try again\.$/);
  assert.match(refused('rate_limited', { retryAfter: '1' }), /Wait 1 second, then try again\.$/);
  for (const retryAfter of [null, undefined, '', '-1', '1.5', 'Wed, 21 Oct 2026 07:28:00 GMT', '<b>9</b>']) {
    assert.match(refused('rate_limited', { retryAfter }), /Wait a minute, then try again\.$/, String(retryAfter));
  }
  // An unknown subject is a 404 that carries a read, not an error code.
  assert.match(m.refusalText({ status: 404, json: { visibility: 'subject_unknown' } }), /subject_unknown\. No subject has this id/);
  // Unknown codes, inherited property names and bodies without a code keep the bare text.
  assert.equal(refused('surprise'), 'The read was refused: surprise.');
  assert.equal(refused('constructor'), 'The read was refused: constructor.');
  assert.equal(m.refusalText({ status: 502, json: null }), 'The read was refused: HTTP 502.');
  assert.equal(m.refusalText({ status: 500, json: { error: { nested: 1 } } }), 'The read was refused: HTTP 500.');
});

test('views drawn from the served snapshot are labelled by its verification state', () => {
  assert.equal(m.snapshotStatus(null).state, 'not_verified');
  assert.match(m.snapshotStatus(null).text, /^Not verified yet/);
  assert.equal(m.snapshotStatus({ outcome: 'verified' }).state, 'verified');
  assert.match(m.snapshotStatus({ outcome: 'verified' }).text, /not proof of authorship/);
  assert.equal(m.snapshotStatus({ outcome: 'partial' }).state, 'partial');
  assert.equal(m.snapshotStatus({ outcome: 'failed' }).state, 'failed');
  // Anything unrecognised is treated as a failure, never as verified.
  assert.equal(m.snapshotStatus({ outcome: 'surprise' }).state, 'failed');
});
