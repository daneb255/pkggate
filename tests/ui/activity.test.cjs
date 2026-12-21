"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const {
  filterEvents,
  paginate,
} = require("../../src/pkggate/ui/static/activity.js");

function event(overrides = {}) {
  return {
    ts: "2026-12-21T20:00:00Z",
    action: "allow",
    ecosystem: "npm",
    package: "lodash",
    version: "4.17.21",
    rule: "allow",
    reason: "No matching advisory",
    request_kind: "metadata",
    ...overrides,
  };
}

test("blank search returns every loaded event without mutating the input", () => {
  const events = [event(), event({ package: "requests" })];
  const result = filterEvents(events, "  ");

  assert.deepEqual(result, events);
  assert.notEqual(result, events);
});

test("search is case-insensitive across all decision fields", () => {
  const events = [
    event(),
    event({ package: "requests", ecosystem: "pypi", version: "2.32.0" }),
    event({ package: "bad-package", action: "block", rule: "denylist", reason: "Known malware" }),
  ];

  assert.deepEqual(filterEvents(events, "LODASH"), [events[0]]);
  assert.deepEqual(filterEvents(events, "2.32"), [events[1]]);
  assert.deepEqual(filterEvents(events, "PYPI"), [events[1]]);
  assert.deepEqual(filterEvents(events, "DENYLIST"), [events[2]]);
  assert.deepEqual(filterEvents(events, "malware"), [events[2]]);
  assert.deepEqual(filterEvents(events, "block"), [events[2]]);
});

test("multiple search terms must all match the same event", () => {
  const events = [
    event({ package: "evil-package", action: "block", reason: "Known malware" }),
    event({ package: "evil-package", action: "allow", reason: "No advisory" }),
  ];

  assert.deepEqual(filterEvents(events, "evil block malware"), [events[0]]);
  assert.deepEqual(filterEvents(events, "evil missing"), []);
});

test("search matches the combined package and version", () => {
  const events = [event({ package: "@scope/pkg", version: "1.2.3" })];
  assert.deepEqual(filterEvents(events, "@scope/pkg@1.2.3"), events);
});

test("pagination returns the requested bounded page", () => {
  const events = Array.from({ length: 50 }, (_, index) => event({ version: String(index) }));
  const result = paginate(events, 3, 10);

  assert.equal(result.page, 3);
  assert.equal(result.pageCount, 5);
  assert.equal(result.pageSize, 10);
  assert.equal(result.total, 50);
  assert.equal(result.start, 21);
  assert.equal(result.end, 30);
  assert.deepEqual(result.events.map((item) => item.version), Array.from({ length: 10 }, (_, i) => String(i + 20)));
});

test("pagination clamps out-of-range and invalid pages", () => {
  const events = Array.from({ length: 23 }, (_, index) => event({ version: String(index) }));

  assert.equal(paginate(events, -4, 10).page, 1);
  assert.equal(paginate(events, 99, 10).page, 3);
  assert.equal(paginate(events, Number.NaN, 10).page, 1);
  assert.equal(paginate(events, 2.9, 10).page, 2);
  assert.equal(paginate(events, 3, 10).end, 23);
});

test("pagination handles empty results and constrains page size", () => {
  const empty = paginate([], 4, 10);
  assert.equal(empty.page, 1);
  assert.equal(empty.pageCount, 1);
  assert.equal(empty.start, 0);
  assert.equal(empty.end, 0);
  assert.deepEqual(empty.events, []);

  assert.equal(paginate([event()], 1, 0).pageSize, 10);
  assert.equal(paginate([event()], 1, 500).pageSize, 50);
});
