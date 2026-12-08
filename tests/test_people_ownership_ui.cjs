const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { test } = require("node:test");
const vm = require("node:vm");

function harness(responses) {
  const renders = [], calls = [], states = [], processingStates = [], timers = new Map(), events = {};
  let nextTimer = 0;
  const clock = { now: 0 };
  class TestDate extends Date { static now() { return clock.now; } }
  const retry = { addEventListener(name, callback) { this[name] = callback; } };
  let reloads = 0;
  const sandbox = vm.createContext({
    document: { querySelector: () => retry },
    window: { addEventListener(name, callback) { events[name] = callback; }, PeopleProcessing: { authorization: (state) => processingStates.push(state.state) } },
    renderPeoplePage: (data) => renders.push(data), updatePeopleAuthorization: (state) => states.push(state),
    loadPeoplePage: () => { reloads += 1; },
    URLSearchParams, AbortController, Date: TestDate,
    setTimeout(callback, delay) { const id = ++nextTimer; timers.set(id, { callback, delay }); return id; },
    clearTimeout: (id) => timers.delete(id),
    fetch: async (url, options) => {
      calls.push({ url, options });
      const next = responses.shift();
      const value = await Promise.race([Promise.resolve(next), new Promise((resolve, reject) => options.signal.addEventListener("abort", () => reject(new Error("aborted"))))]);
      if (value instanceof Error) throw value;
      return { ok: true, json: async () => value };
    },
  });
  vm.runInContext(readFileSync("logscan_web/static/people_ownership.js", "utf8"), sandbox);
  return { renders, calls, states, processingStates, timers, events, clock, retry,
    show: (data) => sandbox.window.PeopleOwnership.show(data),
    failure: (state) => sandbox.window.PeopleOwnership.failure(state),
    claimed: (id, data) => sandbox.window.PeopleOwnership.claimed(id, data),
    unclaimed: (id) => sandbox.window.PeopleOwnership.unclaimed(id),
    settle: () => new Promise(setImmediate),
    latest: () => renders.at(-1),
    reloads: () => reloads,
    async tick(delay) {
      const [id, entry] = [...timers].find(([, timer]) => timer.delay === delay);
      timers.delete(id); clock.now += delay; entry.callback(); await new Promise(setImmediate);
    },
  };
}

const page = (overrides = {}) => ({ people: [{ tmdb_id: 703, name: "Person" }], loading: { refreshing: true }, ...overrides });
const verified = (seconds = 59) => ({ people: [{ tmdb_id: 703, ownership_visible: true, owner: null, can_claim: true }], authorization: { state: "verified", contributor: true, maintainer: false, valid_for_seconds: seconds } });

test("initial ownership verifies without Check again and is independent of every inventory poll", async () => {
  const h = harness([verified()]);
  h.show(page());
  assert.equal(h.latest().authorization.state, "verifying");
  await h.settle();
  assert.equal(h.latest().people[0].can_claim, true);
  assert.equal(h.latest().actions_enabled, false); // Contributor, not Maintainer.
  for (const refreshing of [true, true, false]) h.show(page({ loading: { refreshing } }));
  assert.equal(h.calls.length, 1);
  assert.match(h.calls[0].url, /^\/api\/people\/ownership\?ids=703$/);
  assert.equal(h.latest().people[0].can_claim, true);
  assert.deepEqual(h.processingStates, ["verifying", "verified"]);
});

test("a successful claim updates visible ownership without another verification request", async () => {
  const h = harness([verified()]);
  h.show(page()); await h.settle();
  h.claimed(703, { owner: { name: "Member" }, is_owner: true, can_claim: false });
  assert.equal(h.calls.length, 1);
  assert.equal(h.latest().people[0].is_owner, true);
  assert.equal(h.latest().people[0].can_claim, false);
  h.show(page());
  assert.equal(h.latest().people[0].is_owner, true);
  assert.equal(h.calls.length, 1);
});

test("a claim cannot restore ownership visibility after authorization is denied", async () => {
  const h = harness([verified()]);
  h.show(page()); await h.settle();
  h.failure({ state: "membership_denied" });
  h.claimed(703, { owner: { name: "Member" } });
  assert.equal(h.latest().people[0].ownership_visible, undefined);
  assert.equal(h.calls.length, 1);
});

test("a slower ownership response cannot overwrite a claim completed while it was in flight", async () => {
  let resolve;
  const h = harness([verified(), new Promise((done) => { resolve = done; })]);
  h.show(page()); await h.settle();
  const checking = h.retry.click();
  h.claimed(703, { owner: { name: "Member" } });
  resolve(verified()); await checking; await h.settle();
  assert.equal(h.latest().people[0].is_owner, true);
  assert.equal(h.latest().people[0].can_claim, false);
  assert.equal(h.calls.length, 2);
});

test("a slower ownership response cannot restore a released claim", async () => {
  let resolve;
  const owned = { people: [{ tmdb_id: 703, ownership_visible: true, owner: { name: "Member" }, is_owner: true }], authorization: verified().authorization };
  const h = harness([owned, new Promise((done) => { resolve = done; })]);
  h.show(page()); await h.settle();
  const checking = h.retry.click(); h.unclaimed(703);
  resolve(owned); await checking; await h.settle();
  assert.equal(h.latest().people[0].is_owner, false);
  assert.equal(h.latest().people[0].can_claim, true);
  assert.equal(h.latest().people[0].owner, null);
});

test("slow authorization leaves inventory responsive, then reveals claims without a manual poster refresh", async () => {
  let resolve;
  const h = harness([new Promise((done) => { resolve = done; })]);
  h.show(page()); h.show(page({ loading: { refreshing: false } }));
  assert.equal(h.latest().authorization.state, "verifying");
  assert.equal(h.calls.length, 1);
  resolve(verified()); await h.settle();
  assert.equal(h.latest().people[0].can_claim, true);
});

test("repeated verification for the same visible list shares the in-flight request", async () => {
  let resolve;
  const h = harness([new Promise((done) => { resolve = done; })]);
  h.show(page());
  await h.retry.click(); await h.retry.click();
  assert.equal(h.calls.length, 1);
  resolve(verified()); await h.settle();
  assert.equal(h.calls.length, 1);
  assert.equal(h.latest().authorization.state, "verified");
});

test("verification expiry pauses claims and an intermittent failure retries independently", async () => {
  const h = harness([verified(2), new Error("offline"), verified()]);
  h.show(page()); await h.settle();
  await h.tick(2000);
  assert.equal(h.latest().authorization.state, "service_unavailable");
  assert.equal(h.latest().people[0].can_claim, undefined);
  assert.equal(h.timers.size, 1);
  await h.tick(10000);
  assert.equal(h.latest().authorization.state, "verified");
  assert.equal(h.calls.length, 3);
});

test("rate limiting pauses manual and automatic verification until cooldown expires", async () => {
  const h = harness([{ people: [], authorization: { state: "rate_limited", retry_after: 5, message: "Discord verification is rate limited." } }, verified()]);
  h.show(page()); await h.settle();
  assert.equal(h.latest().authorization.state, "rate_limited");
  await h.retry.click(); h.show(page({ people: [{ tmdb_id: 704 }] }));
  assert.equal(h.calls.length, 1);
  await h.tick(5000);
  assert.equal(h.calls.length, 2);
  assert.equal(h.latest().authorization.state, "verified");
});

test("rate limiting from a mutation immediately removes authority and schedules recovery", async () => {
  const h = harness([verified(), verified()]);
  h.show(page()); await h.settle();
  h.failure({ state: "rate_limited", retry_after: 3, message: "Discord verification is rate limited." });
  assert.equal(h.latest().people[0].can_claim, undefined);
  await h.retry.click(); assert.equal(h.calls.length, 1);
  await h.tick(3000); assert.equal(h.latest().authorization.state, "verified");
});

test("round-trip delay is deducted from the server lifetime and polling never renews it", async () => {
  let resolve;
  const h = harness([new Promise((done) => { resolve = done; }), verified()]);
  h.show(page()); h.clock.now = 10000; resolve(verified(20)); await h.settle();
  assert([...h.timers.values()].some((entry) => entry.delay === 10000));
  h.clock.now = 20001; h.show(page()); await h.settle();
  assert.equal(h.calls.length, 2);
});

test("public polling does not reverify before the bounded browser display expires", async () => {
  const h = harness([verified(60), verified(60)]);
  h.show(page()); await h.settle();
  for (let i = 0; i < 5; i++) { h.clock.now += 10000; h.show(page()); }
  assert.equal(h.calls.length, 1);
  assert([...h.timers.values()].some((entry) => entry.delay === 60000));
  h.clock.now = 60001; h.show(page()); await h.settle();
  assert.equal(h.calls.length, 2);
});

for (const state of ["anonymous", "reauthorization_required", "membership_denied", "credential_storage_unavailable"]) {
  test(`authorization transition ${state} is explicit and cannot become unclaimed`, async () => {
    const h = harness([verified(1), { people: [{ tmdb_id: 703 }], authorization: { state } }]);
    h.show(page()); await h.settle(); await h.tick(1000);
    assert.equal(h.latest().authorization.state, state);
    assert.equal(h.latest().people[0].can_claim, undefined);
    assert.equal(h.latest().people[0].ownership_visible, undefined);
  });
}

test("out-of-order responses and page exit cannot restore stale authority", async () => {
  let resolve;
  const h = harness([new Promise((done) => { resolve = done; }), { people: [], authorization: { state: "membership_denied" } }]);
  h.show(page()); h.show(page({ people: [{ tmdb_id: 704 }] })); await h.settle();
  assert.equal(h.calls.length, 1);
  resolve(verified()); await h.settle();
  assert.equal(h.calls.length, 2);
  assert.equal(h.latest().authorization.state, "membership_denied");
  h.events.pagehide();
  assert.equal(h.timers.size, 0);
});

test("long Discord cooldowns are not truncated to five minutes", async () => {
  const h = harness([{ people: [], authorization: { state: "rate_limited", retry_after: 900 } }, verified()]);
  h.show(page()); await h.settle();
  assert([...h.timers.values()].some((entry) => entry.delay === 900000));
  h.clock.now += 300000; await h.retry.click();
  assert.equal(h.calls.length, 1);
});

test("membership recovery can retry an initially denied private-filter list", async () => {
  const h = harness([verified()]);
  await h.retry.click();
  assert.equal(h.reloads(), 1);
});

test("a zero-lifetime reply never enables claims even before the first verified render", async () => {
  const h = harness([verified(0)]);
  h.show(page()); await h.settle();
  assert.equal(h.latest().authorization.state, "verifying");
  assert.equal(h.latest().people[0].can_claim, undefined);
});

test("a private filter denial erases receipt fields and never reuses its previous subset", async () => {
  const h = harness([verified()]);
  h.show(page({ ownership_filter: "unclaimed" })); await h.settle();
  h.failure({ state: "membership_denied" });
  assert.equal(h.latest().people.length, 0);
  h.failure({ state: "service_unavailable" });
  assert.equal(h.latest().people.length, 0);
});

test("ownership updates do not overwrite separately loaded public person details", async () => {
  const data = verified();
  data.people[0].requested_by = [];
  data.people[0].name = "Unrelated server projection";
  const h = harness([data]);
  h.show(page({ people: [{ tmdb_id: 703, name: "Person", requested_by: [{ name: "Requester" }] }] }));
  await h.settle();
  assert.equal(h.latest().people[0].name, "Person");
  assert.equal(h.latest().people[0].requested_by[0].name, "Requester");
  assert.equal(h.latest().people[0].can_claim, true);
});
