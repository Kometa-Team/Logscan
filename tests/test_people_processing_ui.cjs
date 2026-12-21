const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { test } = require("node:test");
const vm = require("node:vm");
const { randomUUID } = require("node:crypto");

const source = readFileSync("logscan_web/static/people_processing.js", "utf8");
test("dashboard keeps overlapping filters available without crowding primary workflow", () => {
  const template = readFileSync("logscan_web/templates/_people_processing.html", "utf8");
  const [primary, rest] = template.split('<details class="processing-more-statuses">');
  assert.ok(rest, "additional filters are in a collapsed disclosure");
  const additional = rest.split("</details>")[0];
  for (const id of ["unclaimed", "ready", "queued", "processing", "awaiting-review", "qa-intervention", "approved", "publication-attention", "all"]) {
    assert.match(primary, new RegExp(`id="processing-${id}"`));
  }
  for (const id of ["completed", "requires-review", "failed", "cancelled", "action-required", "needs-attention"]) {
    assert.match(additional, new RegExp(`id="processing-${id}"`));
  }
  assert.match(rest, /Counts can overlap/);
  assert.match(primary, /data-tone="approved"[^>]*>Approved \/ Ready to publish/);
  assert.match(primary, /Awaiting Maintainer Review/);
  assert.match(template, /value="Awaiting review">Awaiting Maintainer Review</);
  assert.ok(template.indexOf('id="processing-results-rows"') < template.indexOf('id="processing-approve-reviewed"'));
});

function harness(reply = () => ({})) {
  class Element {
    constructor(tag) { this.tag = tag; this.children = []; this.events = {}; this.hidden = false; this.value = ""; this.textContent = ""; this.dataset = { csrf: "csrf-fixture" }; this.classList = new Set(); this.classList.toggle = (name, enabled) => enabled ? this.classList.add(name) : this.classList.delete(name); }
    append(...items) { this.children.push(...items); }
    prepend(...items) { this.children.unshift(...items); }
    replaceChildren(...items) { this.children = items; }
    addEventListener(name, callback) { this.events[name] = callback; }
    setAttribute(name, value) { this[name] = value; }
    removeAttribute(name) { delete this[name]; }
    showModal() { this.open = true; }
    close() { this.open = false; }
    focus() { this.focused = true; }
    scrollIntoView() { this.scrolled = true; }
  }
  const elements = new Map();
  const get = (id) => { if (!elements.has(id)) elements.set(id, new Element("div")); return elements.get(id); };
  get("batch-progress").hidden = true;
  get("results-panel").hidden = true;
  get("review-panel").hidden = true;
  get("request-list").open = true;
  ["claim", "status", "source"].forEach((id) => { get(id).value = "all"; });
  const calls = [];
  let countsCallback;
  const testSetTimeout = (callback, delay) => {
    if (delay === 30000) { countsCallback = callback; return { unref() {} }; }
    return setTimeout(callback, delay);
  };
  const testClearTimeout = (timer) => { if (timer && typeof timer.unref === "function" && !timer.hasRef) countsCallback = undefined; else clearTimeout(timer); };
  const context = vm.createContext({
    window: { ConfirmDialog: { show: async () => true }, PeopleOwnership: { failure() {}, retry() {} } },
    document: { querySelector: (selector) => get(selector.replace(/^#processing-/, "")), createElement: (tag) => new Element(tag) },
    URLSearchParams, AbortController, setTimeout: testSetTimeout, clearTimeout: testClearTimeout, FormData, crypto: { randomUUID },
    fetch: async (path, options) => { calls.push({ path, options }); const data = await reply(path, options); return { ok: !data.error, json: async () => data }; },
  });
  vm.runInContext(source, context);
  return { context, ui: context.window.PeopleProcessing, model: context.window.PeopleProcessingModel, get, calls, click: async (id) => get(id).events.click(), refreshCounts: async () => countsCallback() };
}
const verified = { state: "verified", contributor: true, maintainer: true };
const person = { tmdb_id: 777, name: "Verified Person", claimant: "Contributor", job: null };
const listed = { people: [person], total: 1, total_pages: 1, paused: false };
const reviewed = { review_id: "a".repeat(32), people: [{ ...person, eligible: true, stage_id: "b".repeat(32), sha256: "c".repeat(64), origin: "tmdb", inventory: { primary: { status: "missing" }, transparent: { status: "missing" } } }] };
function all(element) { return [element, ...element.children.flatMap(all)]; }

test("bulk ownership confirms selection, preserves partial results and retries the same key", async () => {
  let attempts = 0;
  const h = harness((path) => {
    if (path.endsWith("/ownership/batch")) {
      if (++attempts === 1) throw new Error("network lost");
      return { people: [{ tmdb_id: 777, name: "Verified Person", changed: true }, { tmdb_id: 778, name: "Another Person", error: "Already claimed" }] };
    }
    return path.includes("select_all=1") ? { ids: [777, 778] } : listed;
  });
  h.ui.authorization(verified); await h.click("open"); await h.click("select-all");
  let confirmation;
  h.context.window.ConfirmDialog.show = async (value) => { confirmation = value; return true; };
  await h.click("claim-selected");
  assert.match(confirmation.message, /2 requests/);
  assert.match(h.get("message").textContent, /network lost/);
  await h.click("claim-selected");
  const calls = h.calls.filter((call) => call.path.endsWith("/ownership/batch"));
  assert.equal(calls[0].options.body, calls[1].options.body);
  assert.match(h.get("message").textContent, /Verified Person · TMDb 777: Updated.*Another Person · TMDb 778: Already claimed/);
  assert.equal(h.get("count").textContent, "2 selected");
  await h.click("clear"); assert.equal(h.get("count").textContent, "0 selected");
});

test("bulk unclaim reports names even for people not on the visible page", async () => {
  const h = harness((path) => path.includes("select_all=1") ? { ids: [777, 778] } : path.endsWith("/ownership/batch") ? {
    people: [{ tmdb_id: 777, name: "Verified Person", changed: true }, { tmdb_id: 778, name: "Another Person", error: "Only the owner can unclaim this work." }],
  } : listed);
  h.ui.authorization(verified); await h.click("open"); await h.click("select-all"); await h.click("unclaim-selected");
  assert.match(h.get("message").textContent, /Verified Person · TMDb 777: Updated.*Another Person · TMDb 778: Only the owner/);
});

test("maintainer release is a separate confirmed version-bound action", async () => {
  const h = harness((path) => path.endsWith("/ownership/batch") ? { people: [{ tmdb_id: 777, changed: true }] } : { ...listed, people: [{ ...person, claimant: "Other", is_owner: false, claim_version: "v1" }] });
  h.ui.authorization(verified); await h.click("open");
  const button = all(h.get("rows")).find((item) => item.textContent === "Release another user's claim");
  h.context.window.ConfirmDialog.show = async () => false;
  await button.events.click(); assert.equal(h.calls.some((call) => call.path.endsWith("/ownership/batch")), false);
  h.context.window.ConfirmDialog.show = async () => true;
  await button.events.click();
  const body = JSON.parse(h.calls.find((call) => call.path.endsWith("/ownership/batch")).options.body);
  assert.equal(body.action, "maintainer_unclaim"); assert.equal(body.expected_claimed_at, "v1");
});

test("selection spans pages, supports single/multiple selection, and fails atomically at its cap", () => {
  const { model } = harness();
  const selected = model.selection();
  selected.toggle(777, true); selected.add([778, 779]); selected.toggle(778, false);
  assert.deepEqual([...selected.ids()], [777, 779]);
  assert.equal(selected.has(777), true);
  assert.throws(() => selected.add(Array.from({ length: 100 }, (_, index) => index + 1)), /at most 100/);
  assert.equal(selected.ids().length, 2);
  assert.deepEqual([...model.chunks([1, 2, 3, 4, 5], 2)].map((item) => [...item]), [[1, 2], [3, 4], [5]]);
  selected.clear(); assert.equal(selected.ids().length, 0);
});

test("anonymous and failed verification never expose ownership controls", async () => {
  const h = harness(() => listed);
  for (const value of [{ state: "anonymous" }, { state: "service_unavailable" }, { state: "membership_denied" }]) {
    h.ui.authorization(value);
    assert.equal(h.get("open").hidden, true);
    await h.click("open");
    assert.equal(h.get("console").hidden, true);
  }
  assert.equal(h.calls.length, 0);
  assert.equal(h.get("help-public").hidden, false);
  assert.equal(h.get("help-contributor").hidden, true);
  assert.equal(h.get("help-maintainer").hidden, true);
  h.ui.authorization(verified); await h.click("open");
  assert.equal(h.get("console").hidden, false);
  assert.equal(h.get("open")["aria-expanded"], "true");
  assert.equal(h.get("help-public").hidden, true);
  assert.equal(h.get("help-maintainer").hidden, false);
  assert.match(h.get("instructions").textContent, /Approved \/ Ready to publish/);
  h.ui.authorization({ ...verified, maintainer: false });
  assert.equal(h.get("console").hidden, true);
  assert.equal(h.get("open")["aria-expanded"], "false");
  assert.equal(h.get("help-maintainer").hidden, true);
  assert.equal(h.get("help-contributor").hidden, false);
});

test("contributors can manage bulk claims without the Maintainer processing console", async () => {
  const h = harness((path) => path.includes("select_all=1") ? { ids: [777, 778], total: 2 } : listed);
  h.ui.authorization({ ...verified, maintainer: false });
  assert.equal(h.get("open").textContent, "Manage claims");
  await h.click("open");
  assert.match(h.get("instructions").textContent, /Claim selected or Unclaim selected/);
  assert.equal(h.get("review").hidden, true); assert.equal(h.get("views").hidden, true); assert.equal(h.get("options").hidden, true);
  assert.match(h.calls.at(-1).path, /^\/api\/people\/ownership\/inventory\?/);
  await h.click("select-all"); assert.equal(h.get("count").textContent, "2 selected");
  assert.equal(h.get("claim-selected").hidden, false); assert.equal(h.get("unclaim-selected").hidden, false);
  assert.equal(h.calls.some((call) => call.path.startsWith("/api/people/processing?")), false);
});

test("select-all uses the full server-filtered result, not just the visible page", async () => {
  const h = harness((path) => path.includes("select_all=1") ? { ids: [777, 778, 779], total: 3 } : listed);
  h.ui.authorization(verified); await h.click("open");
  h.get("query").value = "Contributor"; h.get("claim").value = "claimed";
  h.get("filters").events.submit({ preventDefault() {} });
  await new Promise(setImmediate);
  await h.click("select-all");
  assert.equal(h.get("count").textContent, "3 selected");
  assert.match(h.calls.at(-1).path, /q=Contributor&claim=claimed/);
  assert.match(h.calls.at(-1).path, /select_all=1/);
});

test("ready and unclaimed views are explicit and claiming requires confirmation", async () => {
  const h = harness((path) => path.endsWith("/claim") ? { owner: { name: "Maintainer" } } : ({ ...listed, people: [{ ...person, claimant: null }] }));
  h.ui.authorization(verified); await h.click("open"); await h.click("unclaimed");
  assert.match(h.calls.at(-1).path, /claim=unclaimed&status=all/);
  assert.equal(h.calls.some((call) => call.path.endsWith("/claim")), false);
  const claim = all(h.get("rows").children[0]).find((item) => item.textContent === "Claim work");
  h.context.window.ConfirmDialog.show = async () => false;
  await claim.events.click();
  assert.equal(h.calls.some((call) => call.path.endsWith("/claim")), false);
  h.context.window.ConfirmDialog.show = async () => true;
  await claim.events.click();
  assert.ok(h.calls.some((call) => call.path === "/api/people/tmdb-777/claim" && call.options.headers["X-CSRF-Token"] === "csrf-fixture"));
  assert.match(h.calls.at(-1).path, /^\/api\/people\/processing\?/);
  await h.click("ready");
  assert.match(h.calls.at(-1).path, /claim=all&status=Ready\+to\+process/);
});

test("status summaries use server aggregates and filter immediately while retaining search", async () => {
  const counts = { all: 40, "Ready to process": 30, Queued: 4, Processing: 1, Completed: 2, "Requires review": 1, Failed: 1, Cancelled: 1 };
  const h = harness(() => ({ ...listed, counts }));
  h.ui.authorization(verified); await h.click("open");
  assert.equal(h.get("count-ready").textContent, "30");
  assert.equal(h.get("count-all").textContent, "40");
  h.get("query").value = "Geena";
  for (const [id, status] of [["queued", "Queued"], ["processing", "Processing"], ["completed", "Completed"], ["requires-review", "Requires review"], ["failed", "Failed"], ["cancelled", "Cancelled"], ["all", "all"]]) {
    await h.click(id);
    const query = new URLSearchParams(h.calls.at(-1).path.split("?")[1]);
    assert.equal(query.get("status"), status);
    assert.equal(query.get("q"), "Geena");
    assert.equal(h.get(id)["aria-pressed"], "true");
  }
});

test("background count updates preserve selection, results and the applied filter", async () => {
  let calls = 0;
  const h = harness(() => ({ ...listed, counts: { all: ++calls === 1 ? 40 : 41 } }));
  h.ui.authorization(verified); await h.click("open"); await h.click("select-page");
  const originalCard = h.get("rows").children[0];
  h.get("query").value = "not yet applied";
  await h.refreshCounts();
  assert.equal(h.get("count-all").textContent, "41");
  assert.equal(h.get("count").textContent, "1 selected");
  assert.equal(h.get("rows").children[0], originalCard);
  assert.equal(new URLSearchParams(h.calls.at(-1).path.split("?")[1]).get("q"), "");
  assert.equal(new URLSearchParams(h.calls.at(-1).path.split("?")[1]).get("counts_only"), "1");
});

test("manual status refresh shows local progress and preserves the working card", async () => {
  let resolveCounts;
  const h = harness((path) => path.includes("counts_only=1") ? new Promise((resolve) => { resolveCounts = resolve; }) : listed);
  h.ui.authorization(verified); await h.click("open"); await h.click("select-page");
  const card = h.get("rows").children[0];
  const pending = h.click("refresh");
  assert.equal(h.get("refresh-progress").dataset.loading, "true");
  assert.match(h.get("refresh-progress").textContent, /Refreshing status counts/);
  assert.equal(h.get("refresh").disabled, true);
  assert.equal(h.get("count").textContent, "1 selected");
  resolveCounts({ counts: { all: 41 } }); await pending;
  assert.equal(h.get("refresh-progress").dataset.loading, "false");
  assert.equal(h.get("refresh").disabled, false);
  assert.equal(h.get("rows").children[0], card);
  assert.equal(h.get("count-all").textContent, "41");
});

test("failed manual status refresh clears progress and leaves the retry available", async () => {
  const h = harness((path) => path.includes("counts_only=1") ? Promise.reject(new Error("Counts unavailable")) : listed);
  h.ui.authorization(verified); await h.click("open"); await h.click("refresh");
  assert.equal(h.get("refresh-progress").dataset.loading, "false");
  assert.equal(h.get("refresh").disabled, false);
  assert.match(h.get("message").textContent, /Counts unavailable/);
});

test("polling, manual refresh and transient verification preserve an open photo and batch review", async () => {
  let counts = 0;
  const h = harness((path) => {
    if (path.endsWith("/processing/photos")) return { profiles: [{ path: "/chosen.jpg", preview_url: "/preview" }] };
    if (path.endsWith("/processing/source")) return { stage_id: "b".repeat(32) };
    if (path.endsWith("/processing/review")) return reviewed;
    return { ...listed, counts: { all: ++counts } };
  });
  h.ui.authorization(verified); await h.click("open"); await h.click("select-page");
  const card = h.get("rows").children[0];
  const picker = all(card).find((item) => item.tag === "details" && item.children.some((child) => child.textContent === "Choose a TMDb photograph"));
  picker.open = true; await picker.events.toggle();
  await all(card).find((item) => item.textContent === "Choose photo 1").events.click();
  await h.click("review");
  const reviewCard = h.get("review-rows").children[0];
  h.get("query").value = "unsaved search";
  let scrollCalls = 0;
  h.get("console").scrollIntoView = () => { scrollCalls++; };
  h.get("query").focus();
  for (let i = 0; i < 3; i++) await h.refreshCounts();
  await h.click("refresh");
  for (const state of ["verifying", "service_unavailable", "rate_limited", "credential_storage_unavailable", "reauthorization_required"]) {
    h.ui.authorization({ state });
    assert.equal(h.get("console").hidden, false);
    assert.equal(h.get("controls").disabled, true);
    assert.equal(h.get("submit").disabled, true);
    h.ui.authorization(verified);
    assert.equal(h.get("controls").disabled, false);
  }
  assert.equal(h.get("rows").children[0], card);
  assert.equal(picker.open, true);
  assert.equal(h.get("review-rows").children[0], reviewCard);
  assert.equal(h.get("review-panel").hidden, false);
  assert.equal(h.get("count").textContent, "1 selected");
  assert.equal(h.get("query").value, "unsaved search");
  assert.equal(h.get("query").focused, true);
  assert.equal(scrollCalls, 0);
  assert.equal(JSON.parse(h.calls.find((call) => call.path.endsWith("/processing/review")).options.body).stages["777"], "b".repeat(32));
  assert.equal(h.get("count-all").textContent, "5");
});

test("confirmed revocation clears preserved work and the image viewer", async () => {
  const h = harness((path) => path.endsWith("/review") ? reviewed : listed);
  h.ui.authorization(verified); await h.click("open"); await h.click("select-page"); await h.click("review");
  h.get("image-viewer").showModal(); h.get("image-full").src = "/private";
  h.ui.authorization({ state: "verifying" });
  h.ui.authorization({ state: "membership_denied" });
  assert.equal(h.get("console").hidden, true);
  assert.equal(h.get("count").textContent, "0 selected");
  assert.equal(h.get("rows").children.length, 0);
  assert.equal(h.get("review-rows").children.length, 0);
  assert.equal(h.get("image-viewer").open, false);
  assert.equal(h.get("image-full").src, undefined);
  h.ui.authorization(verified); await h.click("open");
  assert.equal(h.get("count").textContent, "0 selected");
  assert.equal(h.get("review-panel").hidden, true);
});

test("default review requests verified TMDb import without upload or advanced interaction", async () => {
  const h = harness((path) => path.endsWith("/review") ? { ...reviewed, people: [{ ...reviewed.people[0], origin: "tmdb" }] } : listed);
  h.ui.authorization(verified); await h.click("open"); await h.click("select-page"); await h.click("review");
  const request = h.calls.find((call) => call.path.endsWith("/review"));
  const body = JSON.parse(request.options.body);
  assert.deepEqual(body.stages, {}); assert.equal(body.processing_mode, "automatic_recovery");
  assert.equal(h.calls.some((call) => call.path.endsWith("/source")), false);
  assert.ok(all(h.get("review-rows")).some((item) => item.textContent.includes("TMDb profile")));
});

test("explicit TMDb photograph defaults to automatic recovery", async () => {
  const h = harness((path) => {
    if (path.endsWith("/processing/photos")) return { profiles: [{ path: "/first.jpg", preview_url: "https://image.tmdb.org/t/p/w185/first.jpg" }, { path: "/chosen.jpg", preview_url: "https://image.tmdb.org/t/p/w185/chosen.jpg" }] };
    if (path.endsWith("/processing/source")) return { stage_id: "b".repeat(32) };
    if (path.endsWith("/processing/review")) return { ...reviewed, people: [{ ...reviewed.people[0], origin: "tmdb", tmdb_path: "/chosen.jpg", processing_mode: "automatic_recovery", colour_hint: "low_saturation" }] };
    return listed;
  });
  h.ui.authorization(verified); await h.click("open");
  const card = h.get("rows").children[0];
  const picker = all(card).find((item) => item.tag === "details" && item.children.some((child) => child.textContent === "Choose a TMDb photograph"));
  picker.open = true; await picker.events.toggle();
  await all(card).find((item) => item.textContent === "Choose photo 2").events.click();
  const staged = h.calls.find((call) => call.path.endsWith("/processing/source"));
  assert.deepEqual(JSON.parse(staged.options.body), { source: "tmdb", path: "/chosen.jpg" });
  await h.click("select-page"); await h.click("review");
  const body = JSON.parse(h.calls.find((call) => call.path.endsWith("/processing/review")).options.body);
  assert.equal(body.stages["777"], "b".repeat(32));
  assert.equal(body.source_modes["777"], "automatic_recovery");
  assert.ok(all(h.get("review-rows")).some((item) => item.textContent.includes("may be monochrome")));
});

test("photo loading shows progress beside reload and explains unclaimed requests", async () => {
  let resolvePhotos;
  const h = harness((path) => path.endsWith("/processing/photos") ? new Promise((resolve) => { resolvePhotos = resolve; }) : { ...listed, people: [person, { ...person, tmdb_id: 778, claimant: null }] });
  h.ui.authorization(verified); await h.click("open");
  const [claimed, unclaimed] = h.get("rows").children;
  const details = all(claimed).find((item) => item.tag === "details" && item.children.some((child) => child.textContent === "Choose a TMDb photograph"));
  const reload = all(claimed).find((item) => item.textContent === "Reload TMDb photographs");
  const status = all(details).find((item) => item.className === "processing-action-progress");
  details.open = true; const loading = details.events.toggle();
  assert.equal(status.dataset.loading, "true");
  assert.match(status.textContent, /Loading TMDb photographs/);
  assert.equal(reload.disabled, true);
  await Promise.resolve();
  resolvePhotos({ profiles: [] }); await loading;
  assert.equal(status.dataset.loading, "false");
  assert.equal(reload.disabled, false);
  const unclaimedPicker = all(unclaimed).find((item) => item.tag === "details" && item.children.some((child) => child.textContent === "Choose a TMDb photograph"));
  assert.match(all(unclaimedPicker).find((item) => item.className === "processing-action-progress").textContent, /Claim this request/);
  assert.equal(all(unclaimed).find((item) => item.textContent === "Reload TMDb photographs").disabled, true);
});

test("slow staging is visible, does not block another card, and newest tap wins", async () => {
  const people = [person, { ...person, tmdb_id: 778, name: "Second Person" }];
  const waits = [];
  const h = harness((path, options) => {
    if (path.endsWith("/processing/photos")) return { profiles: [{ path: "/one.jpg", preview_url: "/one" }, { path: "/two.jpg", preview_url: "/two" }] };
    if (path.endsWith("/processing/source")) return new Promise((resolve) => waits.push({ path, body: JSON.parse(options.body), resolve }));
    if (path.endsWith("/processing/review")) return reviewed;
    return { ...listed, people, total: 2 };
  });
  h.ui.authorization(verified); await h.click("open"); await h.click("select-page");
  const [first, second] = h.get("rows").children;
  await Promise.all([first, second].map((card) => all(card).find((item) => item.textContent === "Reload TMDb photographs").events.click()));
  const photo1 = all(first).find((item) => item.textContent === "Choose photo 1");
  const photo2 = all(first).find((item) => item.textContent === "Choose photo 2");
  const other = all(second).find((item) => item.textContent === "Choose photo 1");
  const firstRequest = photo1.events.click();
  assert.equal(photo1.dataset.pending, "true"); assert.equal(photo1["aria-pressed"], "false");
  assert.ok(all(first).some((item) => item.textContent === "Selecting photo 1…" && item.role === "status"));
  assert.equal(h.get("review").disabled, true);
  const latestRequest = photo2.events.click(); const otherRequest = other.events.click();
  assert.equal(photo2.dataset.pending, "true");
  await new Promise(setImmediate);
  assert.equal(waits.length, 2); // The other person runs; the same person's requests are serialized.
  waits.find((entry) => entry.path.includes("778")).resolve({ stage_id: "d".repeat(32) });
  waits.find((entry) => entry.path.includes("777")).resolve({ stage_id: "a".repeat(32) });
  await new Promise(setImmediate);
  assert.equal(photo1["aria-pressed"], "false");
  assert.equal(waits.length, 3); assert.equal(waits[2].body.path, "/two.jpg");
  waits[2].resolve({ stage_id: "b".repeat(32) });
  await Promise.all([firstRequest, latestRequest, otherRequest]);
  assert.equal(photo2["aria-pressed"], "true"); assert.equal(photo2.dataset.pending, "false");
  assert.ok(all(first).some((item) => item.textContent.includes("Photo 2 selected and ready")));
  assert.equal(h.get("review").disabled, false);
  await h.click("review");
  const body = JSON.parse(h.calls.find((entry) => entry.path.endsWith("/processing/review")).options.body);
  assert.equal(body.stages["777"], "b".repeat(32)); assert.equal(body.stages["778"], "d".repeat(32));
});

test("failed staging keeps the previous confirmed photo and reports a local error", async () => {
  let submissions = 0;
  const h = harness((path) => {
    if (path.endsWith("/processing/photos")) return { profiles: [{ path: "/one.jpg" }, { path: "/two.jpg" }] };
    if (path.endsWith("/processing/source")) return ++submissions === 1 ? { stage_id: "a".repeat(32) } : { error: "Staging unavailable" };
    if (path.endsWith("/processing/review")) return reviewed;
    return listed;
  });
  h.ui.authorization(verified); await h.click("open"); await h.click("select-page");
  const card = h.get("rows").children[0]; await all(card).find((item) => item.textContent === "Reload TMDb photographs").events.click();
  const first = all(card).find((item) => item.textContent === "Choose photo 1"), second = all(card).find((item) => item.textContent === "Choose photo 2");
  await first.events.click(); await second.events.click();
  assert.equal(first["aria-pressed"], "true"); assert.equal(second["aria-pressed"], "false");
  assert.ok(all(card).some((item) => /Photo 2 could not be selected: Staging unavailable/.test(item.textContent)));
  await h.click("review"); assert.equal(JSON.parse(h.calls.find((call) => call.path.endsWith("/processing/review")).options.body).stages["777"], "a".repeat(32));
});

test("staging finishes safely across page navigation and cached galleries restore without another download", async () => {
  let finish;
  const h = harness((path) => {
    if (path.endsWith("/processing/photos")) return { profiles: [{ path: "/one.jpg", preview_url: "/one" }] };
    if (path.endsWith("/processing/source")) return new Promise((resolve) => { finish = resolve; });
    return path.includes("page=2") ? { ...listed, people: [{ ...person, tmdb_id: 778 }], total_pages: 2 } : { ...listed, total_pages: 2 };
  });
  h.ui.authorization(verified); await h.click("open"); await h.click("select-page");
  const card = h.get("rows").children[0], picker = all(card).find((item) => item.tag === "details" && item.children.some((child) => child.textContent === "Choose a TMDb photograph"));
  picker.open = true; await picker.events.toggle();
  const pending = all(card).find((item) => item.textContent === "Choose photo 1").events.click();
  await new Promise(setImmediate); await h.click("next");
  finish({ stage_id: "b".repeat(32) }); await pending; await h.click("prev");
  const restored = h.get("rows").children[0];
  assert.equal(all(restored).find((item) => item.tag === "details" && item.children.some((child) => child.textContent === "Choose a TMDb photograph")).open, true);
  assert.equal(all(restored).find((item) => item.textContent === "Choose photo 1")["aria-pressed"], "true");
  assert.equal(h.calls.filter((entry) => entry.path.endsWith("/processing/photos")).length, 1);
  assert.equal(h.get("count").textContent, "1 selected");
});

test("authorization loss fences an in-flight photo and prevents a stale stage becoming selected", async () => {
  let finish;
  const h = harness((path) => path.endsWith("/processing/photos") ? { profiles: [{ path: "/one.jpg" }] } : path.endsWith("/processing/source") ? new Promise((resolve) => { finish = resolve; }) : listed);
  h.ui.authorization(verified); await h.click("open");
  const card = h.get("rows").children[0]; await all(card).find((item) => item.textContent === "Reload TMDb photographs").events.click();
  const photo = all(card).find((item) => item.textContent === "Choose photo 1");
  const pending = photo.events.click(); await new Promise(setImmediate);
  h.ui.authorization({ state: "membership_denied" });
  finish({ stage_id: "b".repeat(32) }); await pending;
  assert.equal(photo["aria-pressed"], "false");
  h.ui.authorization(verified); await h.click("open"); await h.click("select-page");
  assert.ok(!all(h.get("rows")).some((item) => item.textContent.includes("selected and ready")));
});

test("25 selected people stage independently with bounded concurrency and retain expanded galleries", async () => {
  const people = Array.from({ length: 25 }, (_, index) => ({ ...person, tmdb_id: 700 + index, name: `Person ${index}` }));
  let active = 0, peak = 0;
  const pending = [];
  const h = harness((path) => {
    if (path.endsWith("/processing/photos")) return { profiles: [{ path: "/one.jpg", preview_url: "/one" }] };
    if (path.endsWith("/processing/source")) return new Promise((resolve) => { active++; peak = Math.max(peak, active); pending.push(() => { active--; resolve({ stage_id: "b".repeat(32) }); }); });
    return { ...listed, people, total: 25 };
  });
  h.ui.authorization(verified); await h.click("open");
  const cards = [...h.get("rows").children];
  for (const card of cards) {
    const gallery = all(card).find((item) => item.tag === "details" && item.children.some((child) => child.textContent === "Choose a TMDb photograph"));
    gallery.open = true; await gallery.events.toggle();
  }
  await h.click("select-page");
  assert.equal(h.get("count").textContent, "25 selected");
  assert.equal(h.get("rows").children[0], cards[0]);
  const work = cards.map((card) => all(card).find((item) => item.textContent === "Choose photo 1").events.click());
  while (work.length && (pending.length || active === 0)) {
    await new Promise(setImmediate);
    while (pending.length) pending.shift()();
    if (h.calls.filter((entry) => entry.path.endsWith("/processing/source")).length === 25 && active === 0) break;
  }
  await Promise.all(work);
  assert.ok(peak <= 4); assert.equal(h.calls.filter((entry) => entry.path.endsWith("/processing/source")).length, 25);
  assert.ok(cards.every((card) => all(card).some((item) => item.textContent.includes("Photo 1 selected and ready"))));
  assert.ok(cards.every((card) => all(card).some((item) => item.tag === "details" && item.open)));
  await h.click("refresh"); assert.equal(h.get("rows").children[0], cards[0]);
});

test("photo choices show source dimensions and flag potential upscaling", async () => {
  const profiles = [
    { path: "/small.jpg", preview_url: "/small", width: 500, height: 750 },
    { path: "/large.jpg", preview_url: "/large", width: 1200, height: 1800 },
    { path: "/unknown.jpg", preview_url: "/unknown", width: null, height: null },
  ];
  const h = harness((path) => path.endsWith("/processing/photos") ? { profiles } : listed);
  h.ui.authorization(verified); await h.click("open");
  const card = h.get("rows").children[0];
  await all(card).find((item) => item.textContent === "Reload TMDb photographs").events.click();
  const sizes = all(card).filter((item) => item.tag === "span" && (item.textContent.includes("px") || item.textContent === "Dimensions unavailable")).map((item) => item.textContent);
  assert.deepEqual(sizes, ["500 × 750 px · May need upscaling", "1200 × 1800 px", "Dimensions unavailable"]);
});

test("a maintainer explicitly authorizes the selected photo and exact quality-review revision", async () => {
  const revision = "d".repeat(64), sha = "a".repeat(64), job = { id: "e".repeat(32), tmdb_id: 777, status: "Requires review", processing_outcome: "requires_review", head_chop_candidates: [sha], result_revision: revision };
  const h = harness((path) => path.endsWith("/processing/photos") ? { profiles: [{ path: "/photo.jpg", preview_url: "/photo" }] } : path.endsWith("/processing/source") ? { stage_id: "b".repeat(32), sha256: sha } : { ...listed, people: [{ ...person, job }] });
  h.ui.authorization(verified); await h.click("open");
  const card = h.get("rows").children[0];
  const allow = all(card).find((item) => item.textContent === "Process with head-chop exception");
  assert.equal(allow.disabled, true);
  await all(card).find((item) => item.textContent === "Reload TMDb photographs").events.click();
  await all(card).find((item) => item.textContent === "Choose photo 1").events.click();
  assert.equal(allow.disabled, false);
  h.context.window.ConfirmDialog.show = async () => false;
  await allow.events.click();
  assert.equal(h.calls.some((call) => call.path.endsWith("/head-chop-override")), false);
  h.context.window.ConfirmDialog.show = async () => true;
  await allow.events.click();
  const call = h.calls.find((entry) => entry.path.endsWith("/head-chop-override"));
  assert.deepEqual(JSON.parse(call.options.body), { revision, stage_id: "b".repeat(32), confirmation: "head_chop_exception" });
});

test("head-chop exception stays unavailable to contributors and for other photographs", async () => {
  const sha = "a".repeat(64), job = { id: "e".repeat(32), tmdb_id: 777, status: "Requires review", head_chop_candidates: [sha], result_revision: "d".repeat(64) };
  const response = (path) => path.endsWith("/processing/photos") ? { profiles: [{ path: "/other.jpg", preview_url: "/other" }] } : path.endsWith("/processing/source") ? { stage_id: "b".repeat(32), sha256: "c".repeat(64) } : { ...listed, people: [{ ...person, job }] };
  const h = harness(response); h.ui.authorization(verified); await h.click("open");
  const card = h.get("rows").children[0];
  await all(card).find((item) => item.textContent === "Reload TMDb photographs").events.click();
  await all(card).find((item) => item.textContent === "Choose photo 1").events.click();
  assert.equal(all(card).find((item) => item.textContent === "Process with head-chop exception").disabled, true);
  assert.ok(all(card).some((item) => item.textContent.includes("does not match an eligible evaluated photo")));
  const contributor = harness(response); contributor.ui.authorization({ ...verified, maintainer: false }); await contributor.click("open");
  assert.equal(all(contributor.get("rows").children[0]).some((item) => item.textContent === "Process with head-chop exception"), false);
});

test("a mismatched current photo offers the exact saved evaluated photo and exception", async () => {
  const sha = "a".repeat(64), revision = "d".repeat(64);
  const job = { id: "e".repeat(32), tmdb_id: 27589, status: "Requires review", result_revision: revision, head_chop_candidates: [sha], evaluated_sources: [{ sha256: sha, path: "/jackie.jpg", exception_eligible: true }] };
  const jackie = { ...person, tmdb_id: 27589, name: "Jackie Tohn", job };
  const h = harness((path) => path.endsWith("/processing/photos") ? { profiles: [{ path: "/jackie.jpg", preview_url: "/photo" }] } : path.endsWith("/stage-evaluated-source") ? { stage_id: "f".repeat(32), sha256: sha } : path.endsWith("/processing/source") ? { stage_id: "b".repeat(32), sha256: "c".repeat(64) } : { ...listed, people: [jackie] });
  h.ui.authorization(verified); await h.click("open");
  const card = h.get("rows").children[0];
  await all(card).find((item) => item.textContent === "Reload TMDb photographs").events.click();
  assert.ok(all(card).some((item) => item.textContent.includes("Previously evaluated TMDb path")));
  await all(card).find((item) => item.textContent === "Choose photo 1").events.click();
  const action = all(card).find((item) => item.textContent === "Process with head-chop exception");
  assert.equal(action.disabled, true);
  assert.ok(all(card).some((item) => item.textContent.includes("does not match an eligible evaluated photo")));
  await all(card).find((item) => item.textContent === "Select saved evaluated photo 1").events.click();
  assert.equal(action.disabled, false);
  await action.events.click();
  const stage = h.calls.find((call) => call.path.endsWith("/stage-evaluated-source"));
  assert.deepEqual(JSON.parse(stage.options.body), { revision, sha256: sha });
  const override = h.calls.find((call) => call.path.endsWith("/head-chop-override"));
  assert.deepEqual(JSON.parse(override.options.body), { revision, stage_id: "f".repeat(32), confirmation: "head_chop_exception" });
});

function qaPerson(index, eligible = true) {
  const tmdb_id = 777 + index, sha = String(index + 1).repeat(64);
  return { ...person, tmdb_id, name: "QA Person " + index, workflow: "Requires QA intervention",
    job: { id: String(index + 1).repeat(32), tmdb_id, status: "Requires review", result_revision: "d".repeat(64),
      head_chop_candidates: eligible ? [sha] : [],
      evaluated_sources: [{ sha256: sha, path: `/person-${index}.jpg`, exception_eligible: eligible }] } };
}

test("bulk QA review combines exact head-chop exceptions and ordinary retries with one confirmation", async () => {
  const people = [qaPerson(0), qaPerson(1), qaPerson(2, false), qaPerson(3, false)];
  const h = harness((path, options) => {
    if (path.endsWith("/stage-evaluated-source")) {
      const job = people.find((candidate) => path.includes(candidate.job.id)).job;
      return { stage_id: job.id, sha256: job.evaluated_sources[0].sha256 };
    }
    if (path.endsWith("/processing/photos")) return { profiles: [{ path: "/new.jpg", preview_url: "/preview" }] };
    if (path.endsWith("/processing/source")) return { stage_id: "f".repeat(32), sha256: "e".repeat(64) };
    if (path.endsWith("/processing/review")) return { ...reviewed, people: [{ ...reviewed.people[0], tmdb_id: 779, name: "QA Person 2" }] };
    if (path.endsWith("/processing/submit")) return { people: [{ tmdb_id: 779, status: "Queued" }] };
    if (path.endsWith("/head-chop-override")) return path.includes(people[1].job.id) ? { error: "The exact result changed" } : { status: "Queued" };
    return { ...listed, people, total: people.length };
  });
  h.ui.authorization(verified); await h.click("open"); await h.click("qa-intervention");
  assert.equal(h.get("review").textContent, "Review selected QA choices");
  const cards = h.get("rows").children;
  for (const card of cards.slice(0, 2)) await all(card).find((item) => item.textContent === "Select saved evaluated photo 1").events.click();
  await all(cards[2]).find((item) => item.textContent === "Reload TMDb photographs").events.click();
  await all(cards[2]).find((item) => item.textContent === "Choose photo 1").events.click();
  assert.equal(h.get("count").textContent, "3 selected");
  await h.click("select-page");
  await h.click("review");
  assert.equal(h.get("submit").textContent, "Proceed with reviewed QA choices (3)");
  assert.match(h.get("review-status").textContent, /4 of 4 checked · 3 eligible · 1 need attention/);
  assert.match(h.get("review-status").textContent, /2 head-chop exceptions · 1 ordinary retry/);
  assert.equal(all(h.get("review-rows")).filter((item) => item.textContent === "Eligible for head-chop exception").length, 2);
  const request = h.calls.find((call) => call.path.endsWith("/processing/review"));
  assert.deepEqual(JSON.parse(request.options.body).ids, [779]);
  let confirmation;
  h.context.window.ConfirmDialog.show = async (value) => { confirmation = value; return false; };
  await h.click("submit");
  assert.match(confirmation.message, /Allow head-chop for 2 exact selected photographs/);
  assert.equal(h.calls.some((call) => call.path.endsWith("/head-chop-override") || call.path.endsWith("/submit")), false);
  h.context.window.ConfirmDialog.show = async () => true;
  await h.click("submit");
  const overrides = h.calls.filter((call) => call.path.endsWith("/head-chop-override"));
  assert.equal(overrides.length, 2);
  for (const [index, call] of overrides.entries()) {
    const job = people[index].job;
    assert.equal(call.path, `/api/people/jobs/${job.id}/head-chop-override`);
    assert.deepEqual(JSON.parse(call.options.body), { revision: job.result_revision, stage_id: job.id, confirmation: "head_chop_exception" });
  }
  assert.equal(h.get("count").textContent, "2 selected");
  assert.match(h.get("message").textContent, /QA Person 1 · TMDb 778: The exact result changed/);
  assert.match(h.get("message").textContent, /1 unchecked request remains selected/);
});

test("multiple QA photo selections and exception submissions survive a routine membership refresh", async () => {
  const people = [qaPerson(0), qaPerson(1)];
  const staged = [];
  let finishFirstOverride;
  const h = harness((path) => {
    if (path.endsWith("/stage-evaluated-source")) {
      const job = people.find((candidate) => path.includes(candidate.job.id)).job;
      return new Promise((resolve) => staged.push(() => resolve({ stage_id: job.id, sha256: job.evaluated_sources[0].sha256 })));
    }
    if (path.endsWith("/head-chop-override")) {
      if (path.includes(people[0].job.id)) return new Promise((resolve) => { finishFirstOverride = resolve; });
      return { status: "Queued" };
    }
    return { ...listed, people, total: people.length };
  });
  h.ui.authorization(verified); await h.click("open"); await h.click("qa-intervention");
  const pending = h.get("rows").children.map((card) => all(card).find((item) => item.textContent === "Select saved evaluated photo 1").events.click());
  while (staged.length < 2) await new Promise(setImmediate);
  h.ui.authorization({ state: "verifying" });
  staged.forEach((finish) => finish());
  await new Promise(setImmediate);
  assert.equal(h.get("review").disabled, true);
  h.ui.authorization(verified);
  await Promise.all(pending);
  assert.equal(h.get("count").textContent, "2 selected");
  await h.click("review");
  assert.equal(h.get("submit").textContent, "Proceed with reviewed QA choices (2)");
  const approving = h.click("submit");
  while (!finishFirstOverride) await new Promise(setImmediate);
  h.ui.authorization({ state: "verifying" });
  finishFirstOverride({ status: "Queued" });
  await new Promise(setImmediate);
  assert.equal(h.calls.filter((call) => call.path.endsWith("/head-chop-override")).length, 1);
  h.ui.authorization(verified);
  await approving;
  assert.equal(h.calls.filter((call) => call.path.endsWith("/head-chop-override")).length, 2);
  assert.equal(h.get("count").textContent, "0 selected");
});

test("a failed replacement selection cannot silently authorize the previous QA photograph", async () => {
  const candidate = qaPerson(0);
  const h = harness((path) => path.endsWith("/stage-evaluated-source")
    ? { stage_id: candidate.job.id, sha256: candidate.job.evaluated_sources[0].sha256 }
    : path.endsWith("/processing/photos") ? { profiles: [{ path: "/another.jpg" }] }
    : path.endsWith("/processing/source") ? { error: "Photo could not be verified" }
    : { ...listed, people: [candidate] });
  h.ui.authorization(verified); await h.click("open"); await h.click("qa-intervention");
  const card = h.get("rows").children[0];
  await all(card).find((item) => item.textContent === "Select saved evaluated photo 1").events.click();
  await all(card).find((item) => item.textContent === "Reload TMDb photographs").events.click();
  await all(card).find((item) => item.textContent === "Choose photo 1").events.click();
  await h.click("review");
  assert.equal(h.get("submit").disabled, true);
  assert.match(h.get("review-status").textContent, /0 eligible · 1 need attention/);
  assert.equal(h.calls.some((call) => call.path.endsWith("/head-chop-override") || call.path.endsWith("/processing/review")), false);
});

test("ambiguous bulk QA submission can retry the same immutable exception choices", async () => {
  const people = [qaPerson(0), qaPerson(1)];
  let attempts = 0;
  const h = harness((path) => {
    if (path.endsWith("/stage-evaluated-source")) {
      const job = people.find((candidate) => path.includes(candidate.job.id)).job;
      return { stage_id: job.id, sha256: job.evaluated_sources[0].sha256 };
    }
    if (path.endsWith("/head-chop-override")) {
      if (++attempts === 2) throw new Error("network lost");
      return { status: "Queued" };
    }
    return { ...listed, people, total: people.length };
  });
  h.ui.authorization(verified); await h.click("open"); await h.click("qa-intervention");
  for (const card of h.get("rows").children) await all(card).find((item) => item.textContent === "Select saved evaluated photo 1").events.click();
  await h.click("review"); await h.click("submit");
  assert.equal(h.get("review-panel").hidden, false);
  assert.match(h.get("review-status").textContent, /network lost/);
  await h.click("submit");
  const calls = h.calls.filter((call) => call.path.endsWith("/head-chop-override"));
  assert.equal(calls.length, 4);
  assert.equal(calls[0].options.body, calls[2].options.body);
  assert.equal(calls[1].options.body, calls[3].options.body);
  assert.equal(h.get("count").textContent, "0 selected");
});

test("reviewer can explicitly prevent recovery from a selected TMDb photo", async () => {
  const h = harness((path) => path.endsWith("/processing/photos") ? { profiles: [{ path: "/chosen.jpg", preview_url: "https://image.tmdb.org/t/p/w185/chosen.jpg" }] } : path.endsWith("/processing/source") ? { stage_id: "b".repeat(32) } : path.endsWith("/processing/review") ? reviewed : listed);
  h.ui.authorization(verified); await h.click("open");
  const card = h.get("rows").children[0];
  await all(card).find((item) => item.textContent === "Reload TMDb photographs").events.click();
  await all(card).find((item) => item.textContent === "Choose photo 1").events.click();
  const policy = all(card).find((item) => item.tag === "select");
  policy.value = "strict_source"; policy.events.change();
  await h.click("select-page"); await h.click("review");
  assert.equal(JSON.parse(h.calls.find((call) => call.path.endsWith("/processing/review")).options.body).source_modes["777"], "strict_source");
});

test("review shows the exact source and claimant without dispatching; submission is separate", async () => {
  const h = harness((path) => path.endsWith("/review") ? reviewed : path.endsWith("/submit") ? { people: [{ tmdb_id: 777, status: "Queued" }] } : listed);
  h.ui.authorization(verified); await h.click("open"); await h.click("select-page"); await h.click("review");
  assert.equal(h.get("review-panel").hidden, false);
  assert.equal(h.calls.some((call) => call.path.endsWith("/submit")), false);
  const card = h.get("review-rows").children[0];
  assert.ok(card.children.some((child) => child.textContent.includes("Claimant: Contributor")));
  assert.ok(all(card).some((child) => child.textContent === "c".repeat(64)));
  assert.ok(card.children.some((child) => child.src === `/api/people/processing/sources/${"b".repeat(32)}`));
  await h.click("submit");
  const call = h.calls.find((item) => item.path.endsWith("/submit"));
  assert.equal(call.options.headers["X-CSRF-Token"], "csrf-fixture");
  assert.equal(JSON.parse(call.options.body).review_id, "a".repeat(32));
  assert.match(h.get("message").textContent, /does not approve or publish/);
  assert.match(h.get("message").textContent, /Verified Person · TMDb 777: Queued/);
});

test("review and submit show local accessible progress while requests are pending", async () => {
  let resolveReview, resolveSubmit;
  const h = harness((path) => {
    if (path.endsWith("/review")) return new Promise((resolve) => { resolveReview = resolve; });
    if (path.endsWith("/submit")) return new Promise((resolve) => { resolveSubmit = resolve; });
    return listed;
  });
  h.ui.authorization(verified); await h.click("open"); await h.click("select-page");
  const reviewing = h.click("review");
  assert.equal(h.get("review-progress").dataset.loading, "true");
  assert.match(h.get("review-progress").textContent, /Reviewing/);
  assert.equal(h.get("review-panel").hidden, false);
  assert.equal(h.get("request-list").open, false);
  assert.equal(h.get("review-title").scrolled, true);
  assert.match(h.get("review-status").textContent, /Checking requests 1–1 of 1/);
  assert.equal(h.get("submit").disabled, true);
  resolveReview(reviewed); await reviewing;
  assert.equal(h.get("review-progress").dataset.loading, "false");
  const submitting = h.click("submit");
  assert.equal(h.get("submit-progress").dataset.loading, "true");
  assert.match(h.get("submit-progress").textContent, /Submitting/);
  resolveSubmit({ people: [{ tmdb_id: 777, status: "Queued" }] }); await submitting;
  assert.equal(h.get("submit-progress").dataset.loading, "false");
  assert.match(h.get("message").textContent, /Verified Person · TMDb 777: Queued/);
});

test("automatic Discord verification renewal cannot discard an in-flight bulk request review", async () => {
  const ids = Array.from({ length: 24 }, (_, index) => 777 + index);
  const pending = [];
  const h = harness((path, options) => {
    if (path.includes("select_all=1")) return { ids };
    if (path.endsWith("/review")) {
      const group = JSON.parse(options.body).ids;
      return new Promise((resolve) => pending.push(() => resolve({ ...reviewed, people: group.map((tmdb_id) => ({ ...reviewed.people[0], tmdb_id })) })));
    }
    return listed;
  });
  h.ui.authorization(verified); await h.click("open"); await h.click("select-all");
  const review = h.click("review");
  h.ui.authorization({ state: "verifying" });
  pending.shift()();
  await new Promise(setImmediate);
  assert.match(h.get("review-status").textContent, /Waiting for the automatic Discord membership refresh/);
  assert.equal(h.get("submit").disabled, true);
  assert.equal(h.get("review-rows").children.length, 0);
  h.ui.authorization(verified);
  while (!pending.length) await Promise.resolve();
  assert.equal(h.get("review-rows").children.length, 20);
  h.ui.authorization({ state: "verifying" });
  h.ui.authorization(verified);
  pending.shift()();
  await review;
  assert.equal(h.get("review-rows").children.length, 24);
  assert.equal(h.get("review-panel").hidden, false);
  assert.equal(h.get("submit").disabled, false);
  assert.equal(h.get("submit").textContent, "Submit for processing (24)");
});

test("automatic Discord verification renewal also preserves an in-flight bulk submission", async () => {
  const ids = Array.from({ length: 24 }, (_, index) => 777 + index);
  const h = harness((path, options) => {
    if (path.includes("select_all=1")) return { ids };
    if (path.endsWith("/review")) {
      const group = JSON.parse(options.body).ids;
      return { ...reviewed, review_id: String(group[0]), people: group.map((tmdb_id) => ({ ...reviewed.people[0], tmdb_id })) };
    }
    if (path.endsWith("/submit")) {
      const first = JSON.parse(options.body).review_id === "777";
      const people = (first ? ids.slice(0, 20) : ids.slice(20)).map((tmdb_id) => ({ tmdb_id, status: "Queued" }));
      if (first) return new Promise((resolve) => { finish = () => resolve({ people }); });
      return { people };
    }
    return listed;
  });
  let finish;
  h.ui.authorization(verified); await h.click("open"); await h.click("select-all"); await h.click("review");
  const submission = h.click("submit");
  h.ui.authorization({ state: "verifying" });
  finish();
  await new Promise(setImmediate);
  assert.match(h.get("review-status").textContent, /Waiting for the automatic Discord membership refresh/);
  assert.equal(h.calls.filter((call) => call.path.endsWith("/submit")).length, 1);
  h.ui.authorization(verified); await submission;
  assert.equal(h.calls.filter((call) => call.path.endsWith("/submit")).length, 2);
  assert.equal(h.get("count").textContent, "0 selected");
  assert.equal(h.get("review-panel").hidden, true);
});

test("membership denial during a review refresh cannot expose the returned review", async () => {
  let finish;
  const h = harness((path) => path.endsWith("/review") ? new Promise((resolve) => { finish = resolve; }) : listed);
  h.ui.authorization(verified); await h.click("open"); await h.click("select-page");
  const review = h.click("review");
  h.ui.authorization({ state: "verifying" });
  finish(reviewed);
  await new Promise(setImmediate);
  h.ui.authorization({ state: "membership_denied" });
  await review;
  assert.equal(h.get("console").hidden, true);
  assert.equal(h.get("review-panel").hidden, true);
  assert.equal(h.get("review-rows").children.length, 0);
  assert.equal(h.get("submit").disabled, true);
});

test("a failed second verification batch keeps the first batch available and preserves unchecked requests", async () => {
  const ids = Array.from({ length: 24 }, (_, index) => 777 + index);
  let secondBatch;
  const h = harness((path, options) => {
    if (path.includes("select_all=1")) return { ids };
    if (path.endsWith("/review")) {
      const group = JSON.parse(options.body).ids;
      if (group.length === 4) return new Promise((resolve) => { secondBatch = resolve; });
      return { ...reviewed, people: group.map((tmdb_id) => ({ ...reviewed.people[0], tmdb_id })) };
    }
    if (path.endsWith("/submit")) return { people: ids.slice(0, 20).map((tmdb_id) => ({ tmdb_id, status: "Queued" })) };
    return listed;
  });
  h.ui.authorization(verified); await h.click("open"); await h.click("ready"); await h.click("select-all");
  assert.equal(h.get("claim-selected").hidden, true);
  assert.equal(h.get("review-results").hidden, true);
  assert.equal(h.get("review").hidden, false);
  const pending = h.click("review");
  while (!secondBatch) await Promise.resolve();
  assert.match(h.get("review-status").textContent, /Checking requests 21–24 of 24/);
  assert.equal(h.get("review-rows").children.length, 20);
  assert.equal(h.get("submit").disabled, true);
  secondBatch({ error: "Verification unavailable" }); await pending;
  assert.equal(h.get("review-panel").hidden, false);
  assert.match(h.get("review-status").textContent, /20 of 24 checked · 20 eligible.*Verification unavailable/);
  assert.equal(h.get("submit").disabled, false);
  assert.equal(h.get("submit-end").textContent, "Submit for processing (20)");
  await h.click("submit-end");
  assert.equal(h.get("count").textContent, "4 selected");
  assert.match(h.get("message").textContent, /4 unchecked requests remain selected/);
  assert.equal(h.calls.filter((call) => call.path.endsWith("/submit")).length, 1);
});

test("inventory failure during submission retains the selected photo for a fresh review", async () => {
  let reviews = 0;
  const h = harness((path) => path.endsWith("/processing/photos") ? { profiles: [{ path: "/chosen.jpg", preview_url: "/photo" }] }
    : path.endsWith("/processing/source") ? { stage_id: "b".repeat(32), sha256: "c".repeat(64) }
    : path.endsWith("/processing/review") ? (reviews++, reviewed)
    : path.endsWith("/processing/submit") ? { people: [{ tmdb_id: 777, error: "Artwork verification unavailable", retry_artwork_verification: true }] }
    : listed);
  h.ui.authorization(verified); await h.click("open"); await h.click("select-page");
  const card = h.get("rows").children[0];
  await all(card).find((item) => item.textContent === "Reload TMDb photographs").events.click();
  await all(card).find((item) => item.textContent === "Choose photo 1").events.click();
  await h.click("review"); await h.click("submit");
  assert.equal(h.get("count").textContent, "1 selected");
  const retry = all(h.get("message")).find((item) => item.textContent === "Retry artwork verification");
  assert.ok(retry); await retry.events.click();
  assert.equal(reviews, 2);
  const calls = h.calls.filter((item) => item.path.endsWith("/processing/review"));
  assert.equal(JSON.parse(calls[0].options.body).stages["777"], JSON.parse(calls[1].options.body).stages["777"]);
});

test("partial submission keeps requests whose artwork verification failed", async () => {
  const h = harness((path) => path.includes("select_all=1") ? { ids: [777, 778] }
    : path.endsWith("/processing/review") ? { ...reviewed, people: [reviewed.people[0], { tmdb_id: 778, name: "Other", eligible: false, error: "Artwork verification unavailable", retry_artwork_verification: true }] }
    : path.endsWith("/processing/submit") ? { people: [{ tmdb_id: 777, status: "Queued" }] }
    : listed);
  h.ui.authorization(verified); await h.click("open"); await h.click("select-all");
  await h.click("review"); await h.click("submit");
  assert.equal(h.get("count").textContent, "1 selected");
  await all(h.get("message")).find((item) => item.textContent === "Retry artwork verification").events.click();
  const calls = h.calls.filter((item) => item.path.endsWith("/processing/review"));
  assert.deepEqual(JSON.parse(calls.at(-1).options.body).ids, [778]);
});

test("failed submission clears local progress and leaves the review retryable", async () => {
  const h = harness((path) => path.endsWith("/review") ? reviewed : path.endsWith("/submit") ? Promise.reject(new Error("network lost")) : listed);
  h.ui.authorization(verified); await h.click("open"); await h.click("select-page"); await h.click("review"); await h.click("submit");
  assert.equal(h.get("submit-progress").dataset.loading, "false");
  assert.match(h.get("message").textContent, /network lost/);
  assert.equal(h.get("review-panel").hidden, false);
});

test("approval requires explicit confirmation and submits the reviewed exact binding", async () => {
  const binding = { manifest_sha256: "a".repeat(64), original_source_sha256: "b".repeat(64), selected_source_sha256: "b".repeat(64), output_sha256: { original: "c".repeat(64), transparent: "d".repeat(64) } };
  const result = { tmdb_id: 777, outcome: "succeeded", sources: [], candidate_evaluations: [], outputs: { original: { sha256: "c".repeat(64) }, transparent: { sha256: "d".repeat(64) } }, revision: "e".repeat(64), approval_binding: binding };
  const h = harness((path) => path.endsWith("/review") ? result : path.endsWith("/approve") ? { approved: true } : { ...listed, people: [{ ...person, workflow: "Awaiting review", job: { id: "job", status: "Completed" } }] });
  h.ui.authorization(verified); await h.click("open");
  const card = h.get("rows").children[0];
  await all(card).find((item) => item.textContent === "Review processing evidence").events.click();
  const approve = all(card).find((item) => item.textContent === "Approve exact result");
  h.context.window.ConfirmDialog.show = async () => false; await approve.events.click();
  assert.equal(h.calls.some((call) => call.path.endsWith("/approve")), false);
  h.context.window.ConfirmDialog.show = async () => true; await approve.events.click();
  const sent = JSON.parse(h.calls.find((call) => call.path.endsWith("/approve")).options.body);
  assert.equal(sent.revision, result.revision); assert.deepEqual(sent.approval_binding, binding);
});

test("selected processed results require evidence and explicit marking before batch approval", async () => {
  const binding = { manifest_sha256: "a".repeat(64) };
  const evidence = { tmdb_id: 777, outcome: "succeeded", sources: [], candidate_evaluations: [], outputs: { original: { sha256: "c".repeat(64) }, transparent: { sha256: "d".repeat(64) } }, revision: "revision", approval_binding: binding };
  const h = harness((path) => {
    if (path.includes("select_all=1")) return { ids: [777, 778] };
    if (path.endsWith("tmdb-777/processing")) return { jobs: [{ id: "job777", tmdb_id: 777, name: "First Person", status: "Completed" }] };
    if (path.endsWith("tmdb-778/processing")) return { jobs: [{ id: "job778", name: "Second Person", status: "Processing" }] };
    if (path.endsWith("job777/review")) return evidence;
    if (path.endsWith("/approve")) return { approved: true };
    return listed;
  });
  h.ui.authorization(verified); await h.click("open"); await h.click("select-all"); await h.click("review-results");
  assert.equal(h.get("results-panel").hidden, false);
  const [card, unavailable] = h.get("results-rows").children;
  assert.ok(all(unavailable).some((item) => item.textContent.includes("no unapproved completed result")));
  assert.ok(!all(card).some((item) => item.textContent === "Approve exact result"));
  const checkbox = all(card).find((item) => item.type === "checkbox");
  assert.equal(checkbox.disabled, false); assert.equal(h.get("approve-reviewed").disabled, true);
  assert.equal(h.calls.filter((item) => item.path.endsWith("job777/review")).length, 1);
  checkbox.checked = true; checkbox.events.change();
  h.context.window.ConfirmDialog.show = async () => false; await h.click("approve-reviewed");
  assert.equal(h.calls.some((call) => call.path.endsWith("/approve")), false);
  h.context.window.ConfirmDialog.show = async () => true; await h.click("approve-reviewed");
  const call = h.calls.find((item) => item.path.endsWith("/approve"));
  assert.deepEqual(JSON.parse(call.options.body), { revision: "revision", approval_binding: binding });
  assert.equal(checkbox.disabled, true); assert.match(h.get("approval-message").textContent, /First Person · TMDb 777: Approved/);
  assert.equal(h.calls.some((entry) => entry.path.includes("publish")), false);
});

test("Maintainer review uses compact multi-selection and moves focus to the loaded review", async () => {
  let resolveResult;
  const h = harness((path) => {
    if (path.endsWith("tmdb-777/processing")) return new Promise((resolve) => { resolveResult = resolve; });
    if (path.endsWith("tmdb-778/processing")) return { jobs: [] };
    return { ...listed, people: [person, { ...person, tmdb_id: 778, name: "Second Person" }] };
  });
  h.ui.authorization(verified); await h.click("open"); await h.click("awaiting-review");
  const unavailableActions = ["claim-selected", "unclaim-selected", "publish-selected", "publish-all", "publication-batches", "review"];
  for (const id of unavailableActions) {
    assert.equal(h.get(id).hidden, false, id);
    assert.equal(h.get(id).disabled, true, id);
  }
  assert.equal(h.get("options").hidden, true);
  for (const id of ["select-page", "select-all", "clear", "review-results"]) assert.equal(h.get(id).hidden, false, id);
  assert.equal(h.get("review-results").disabled, true);
  for (const row of h.get("rows").children) {
    assert.deepEqual(all(row).map((item) => item.tag), ["article", "label", "input", "strong"]);
    assert.equal(all(row)[2].type, "checkbox");
  }

  await h.click("select-page");
  assert.equal(h.get("count").textContent, "2 selected");
  const pending = h.click("review-results");
  while (!resolveResult) await Promise.resolve();
  assert.equal(h.get("results-panel").hidden, false);
  assert.equal(h.get("review-results")["aria-expanded"], "true");
  assert.equal(h.get("results-title").focused, true);
  assert.equal(h.get("results-title").scrolled, true);
  assert.equal(h.get("request-list").open, false);
  resolveResult({ jobs: [] }); await pending;
  assert.deepEqual(h.get("results-rows").children.map((card) => [card.tag, card.open]), [["details", true], ["details", false]]);
  await h.click("results-back");
  assert.equal(h.get("review-results").focused, true);
  assert.equal(h.get("review-results").scrolled, true);
  assert.equal(h.get("count").textContent, "2 selected");
  assert.equal(h.get("request-list").open, true);

  await h.click("approved");
  assert.equal(h.get("results-panel").hidden, true);
  assert.equal(h.get("review-results")["aria-expanded"], "false");
  assert.equal(h.get("publish-selected").hidden, false);
  assert.equal(h.get("publication-batches").hidden, false);
});

test("each workflow filter enables only its relevant bulk actions and selection", async () => {
  const h = harness(() => ({ ...listed, people: [{ ...person, job: { id: "result", status: "Completed" } }] }));
  const ownership = ["claim-selected", "unclaim-selected"];
  const publication = ["publish-selected", "publish-all", "publication-batches"];
  const allActions = [...ownership, "review", "review-results", ...publication];
  const filters = {
    unclaimed: ["claim-selected"],
    ready: ["review"],
    queued: [],
    processing: [],
    completed: ["review-results"],
    "requires-review": ["review"],
    failed: ["review"],
    cancelled: ["review"],
    "action-required": [],
    "qa-intervention": ["review"],
    "awaiting-review": ["review-results"],
    approved: publication,
    publishing: ["publication-batches"],
    "awaiting-merge": ["publication-batches"],
    published: ["publication-batches"],
    "publication-attention": ["publication-batches"],
    "needs-attention": ["review"],
    all: allActions,
  };
  h.ui.authorization(verified); await h.click("open");
  async function check(enabled) {
    const selectable = enabled.some((id) => !["publication-batches", "publish-all"].includes(id));
    assert.equal(h.get("select-page").disabled, !selectable);
    assert.equal(h.get("select-all").disabled, !selectable);
    if (selectable) await h.click("select-page");
    assert.deepEqual(allActions.filter((id) => !h.get(id).disabled), allActions.filter((id) => enabled.includes(id)));
  }
  for (const [filter, enabled] of Object.entries(filters)) {
    await h.click(filter);
    await check(enabled);
  }
  for (const [status, enabled] of [["Not queued", [...ownership, "review"]], ["Partially merged", ["publication-batches"]]]) {
    h.get("status").value = status;
    h.get("filters").events.submit({ preventDefault() {} });
    await new Promise(setImmediate);
    await check(enabled);
  }
});

test("Processed only selects artwork that still needs review and keeps request details collapsed", async () => {
  const h = harness((path) => path.includes("select_all=1") ? { ids: [777] } : { ...listed, people: [
    { ...person, job: { id: "waiting", status: "Completed" } },
    { ...person, tmdb_id: 778, job: { id: "approved", status: "Completed", approved: true } },
  ] });
  h.ui.authorization(verified); await h.click("open"); await h.click("completed");
  const [waiting, approved] = h.get("rows").children;
  const details = all(waiting).find((item) => item.tag === "details");
  assert.equal(details.open, false);
  assert.equal(all(approved).find((item) => item.type === "checkbox").disabled, true);
  await h.click("select-page");
  assert.equal(h.get("count").textContent, "1 selected");
  await h.click("select-all");
  assert.equal(new URLSearchParams(h.calls.at(-1).path.split("?")[1]).get("status"), "Awaiting review");
  assert.equal(h.get("count").textContent, "1 selected");
});

test("dashboard steps follow the applied status when the advanced filter has an unsaved change", async () => {
  const h = harness(() => listed);
  h.ui.authorization(verified); await h.click("open");
  h.get("status").value = "Queued";
  await h.click("queued");
  assert.match(h.calls.at(-1).path, /status=Queued/);
  assert.equal(h.get("queued")["aria-pressed"], "true");
  assert.equal(h.get("review").disabled, true);
  await h.click("queued");
  assert.match(h.calls.at(-1).path, /status=all/);
});

test("batch approval reports partial failure and retries only the failed reviewed result", async () => {
  let secondAttempts = 0;
  const evidence = { outcome: "succeeded", sources: [], candidate_evaluations: [], outputs: {}, revision: "revision", approval_binding: { original: "exact" } };
  const h = harness((path) => {
    if (path.includes("select_all=1")) return { ids: [777, 778] };
    if (path.endsWith("tmdb-777/processing")) return { jobs: [{ id: "one", name: "First", status: "Completed" }] };
    if (path.endsWith("tmdb-778/processing")) return { jobs: [{ id: "two", name: "Second", status: "Completed" }] };
    if (path.endsWith("/review")) return evidence;
    if (path.endsWith("two/approve") && ++secondAttempts === 1) return { error: "Revision changed" };
    if (path.endsWith("/approve")) return { approved: true };
    return listed;
  });
  h.ui.authorization(verified); await h.click("open"); await h.click("select-all"); await h.click("review-results");
  for (const card of h.get("results-rows").children) {
    const mark = all(card).find((item) => item.type === "checkbox"); mark.checked = true; mark.events.change();
  }
  await h.click("approve-reviewed");
  assert.match(h.get("approval-message").textContent, /First · TMDb 777: Approved.*Second · TMDb 778: Revision changed/);
  await h.click("approve-reviewed");
  assert.equal(h.calls.filter((item) => item.path.endsWith("one/approve")).length, 1);
  assert.equal(h.calls.filter((item) => item.path.endsWith("two/approve")).length, 2);
});

test("rejecting one result keeps the other result marked in the bulk review", async () => {
  const evidence = { outcome: "succeeded", sources: [], candidate_evaluations: [], outputs: {}, revision: "revision", approval_binding: { original: "exact" } };
  const h = harness((path) => {
    if (path.includes("select_all=1")) return { ids: [777, 778] };
    if (path.endsWith("tmdb-777/processing")) return { jobs: [{ id: "one", name: "First", status: "Completed" }] };
    if (path.endsWith("tmdb-778/processing")) return { jobs: [{ id: "two", name: "Second", status: "Completed" }] };
    if (path.endsWith("/review")) return evidence;
    return listed;
  });
  h.ui.authorization(verified); await h.click("open"); await h.click("select-all"); await h.click("review-results");
  const [first, second] = h.get("results-rows").children;
  for (const card of [first, second]) {
    const mark = all(card).find((item) => item.type === "checkbox");
    mark.checked = true;
    mark.events.change();
  }
  await all(first).find((item) => item.textContent === "Reject result and choose another photo").events.click();
  assert.equal(h.get("results-panel").hidden, false);
  assert.equal(h.get("approve-reviewed").disabled, false);
  assert.ok(all(first).some((item) => item.textContent.startsWith("Rejected.")));
  await h.click("approve-reviewed");
  assert.deepEqual(h.calls.filter((call) => call.path.endsWith("/approve")).map((call) => call.path), ["/api/people/jobs/two/approve"]);
});

test("revoked authorization clears selected result reviews before they can be approved", async () => {
  let resolveEvidence;
  const h = harness((path) => {
    if (path.endsWith("tmdb-777/processing")) return { jobs: [{ id: "one", name: "First", status: "Completed" }] };
    if (path.endsWith("one/review")) return new Promise((resolve) => { resolveEvidence = resolve; });
    return listed;
  });
  h.ui.authorization(verified); await h.click("open"); await h.click("select-page");
  const pending = h.click("review-results");
  while (!resolveEvidence) await Promise.resolve();
  h.ui.authorization({ state: "membership_denied" });
  resolveEvidence({ outcome: "succeeded", sources: [], candidate_evaluations: [], outputs: {}, revision: "revision", approval_binding: {} });
  await pending;
  assert.equal(h.get("results-panel").hidden, true);
  assert.equal(h.get("results-rows").children.length, 0);
  assert.equal(h.calls.some((item) => item.path.endsWith("/approve")), false);
});

test("existing artwork needs a confirmed replacement before review submits replacement intent", async () => {
  const h = harness((path) => path.endsWith("/processing/artwork") ? { name: "Verified Person", classification: "existing", can_replace: true, styles: { primary: { status: "present" }, transparent: { status: "present" } } } : path.endsWith("/review") ? reviewed : listed);
  h.ui.authorization(verified); await h.click("open");
  const card = h.get("rows").children[0];
  await all(card).find((item) => item.textContent === "Review existing artwork").events.click();
  const replacement = all(card).find((item) => item.textContent === "Prepare replacement");
  h.context.window.ConfirmDialog.show = async () => false; await replacement.events.click();
  assert.equal(h.get("count").textContent, "0 selected");
  h.context.window.ConfirmDialog.show = async () => true; await replacement.events.click();
  await h.click("review");
  assert.deepEqual(JSON.parse(h.calls.find((call) => call.path.endsWith("/review")).options.body).replacement_ids, [777]);
});

test("review existing artwork shows local progress while checking and clears it on success or failure", async () => {
  let resolveArtwork, fail = false;
  const h = harness((path) => path.endsWith("/processing/artwork") ? (fail ? Promise.reject(new Error("Inventory unavailable")) : new Promise((resolve) => { resolveArtwork = resolve; })) : listed);
  h.ui.authorization(verified); await h.click("open");
  const card = h.get("rows").children[0];
  const button = all(card).find((item) => item.textContent === "Review existing artwork");
  const progress = all(card).find((item) => item.className === "processing-action-progress" && item["aria-live"] === "polite");
  const pending = button.events.click();
  assert.equal(progress.dataset.loading, "true"); assert.match(progress.textContent, /Checking existing artwork/);
  resolveArtwork({ classification: "missing", styles: { primary: { status: "missing" }, transparent: { status: "missing" } } });
  await pending; assert.equal(progress.dataset.loading, "false");
  assert.ok(all(card).some((item) => item.textContent.includes("Both canonical images are missing")));
  fail = true; await button.events.click();
  assert.equal(progress.dataset.loading, "false"); assert.match(h.get("message").textContent, /Inventory unavailable/);
});

test("workflow filters use authoritative counts and stepper marks human intervention", async () => {
  const h = harness(() => ({ ...listed, counts: { "Awaiting review": 7, "Approved / Ready to publish": 2 }, people: [{ ...person, workflow: "Requires QA intervention" }] }));
  h.ui.authorization(verified); await h.click("open");
  assert.equal(h.get("count-awaiting-review").textContent, "7"); assert.equal(h.get("count-approved").textContent, "2");
  const content = all(h.get("rows"));
  assert.ok(content.some((item) => item.className === "blocked" && item["aria-current"] === "step"));
  assert.ok(content.some((item) => item.textContent.includes("Review the quality failure")));
  await h.click("action-required"); assert.match(h.calls.at(-1).path, /status=Action\+required/);
});

test("Maintainer cards distinguish review, waiting for the publisher, and PR review", async () => {
  const h = harness(() => ({ ...listed, counts: { "PRs awaiting merge": 1 }, people: [
    { ...person, workflow: "Awaiting review", job: { id: "review", status: "Completed" } },
    { ...person, tmdb_id: 778, workflow: "Publishing", job: { id: "queued", status: "Completed", publication_status: "queued" } },
    { ...person, tmdb_id: 779, workflow: "PRs awaiting merge", job: { id: "merge", status: "Completed", publication_status: "awaiting_merge" } },
  ] }));
  h.ui.authorization(verified); await h.click("open");
  const statuses = h.get("rows").children.map((card) => card.children[1].textContent);
  assert.deepEqual(statuses, ["Awaiting Maintainer Review", "Queued for publisher", "PRs awaiting merge"]);
  assert.equal(h.get("count-awaiting-merge").textContent, "1");
  await h.click("awaiting-merge");
  assert.match(h.calls.at(-1).path, /status=PRs\+awaiting\+merge/);
});

test("ambiguous submission retries the same durable idempotency key", async () => {
  let attempts = 0;
  const h = harness((path) => {
    if (path.endsWith("/review")) return reviewed;
    if (path.endsWith("/submit")) { if (++attempts === 1) throw new Error("network lost"); return { people: [{ tmdb_id: 777, status: "Queued" }] }; }
    return listed;
  });
  h.ui.authorization(verified); await h.click("open"); await h.click("select-page"); await h.click("review");
  await h.click("submit"); assert.match(h.get("message").textContent, /network lost/);
  await h.click("submit");
  const requests = h.calls.filter((item) => item.path.endsWith("/submit"));
  assert.equal(requests.length, 2);
  assert.equal(requests[0].options.body, requests[1].options.body);
});

test("daily and queue admission failures remain visible alongside successful submissions", async () => {
  const h = harness((path) => path.endsWith("/review") ? reviewed : path.endsWith("/submit") ? {
    people: [
      { tmdb_id: 777, status: "Queued" },
      { tmdb_id: 778, status: 429, error: "Daily artwork preparation limit reached (1,000 jobs per owner in a rolling 24 hours). Try again when earlier jobs age out." },
      { tmdb_id: 779, status: 429, error: "The bounded processing queue is full." },
    ],
  } : listed);
  h.ui.authorization(verified); await h.click("open"); await h.click("select-page"); await h.click("review"); await h.click("submit");
  assert.match(h.get("message").textContent, /TMDb 777: Queued/);
  assert.match(h.get("message").textContent, /TMDb 778: Daily artwork preparation limit reached.*1,000.*rolling 24 hours/);
  assert.match(h.get("message").textContent, /TMDb 779: The bounded processing queue is full/);
});

test("Contributor individual flow reviews only their claimed person and has no inventory controls", async () => {
  const h = harness((path) => path.endsWith("/review") ? reviewed : { claimant: "Contributor", jobs: [] });
  h.ui.authorization({ ...verified, maintainer: false });
  await h.ui.individual({ ...person, is_owner: true });
  assert.equal(h.get("console").hidden, false);
  assert.equal(h.get("filters").hidden, true);
  assert.equal(h.get("selection").hidden, true);
  await h.click("review");
  assert.deepEqual(JSON.parse(h.calls.at(-1).options.body).ids, [777]);
  h.ui.authorization({ state: "reauthorization_required" });
  assert.equal(h.get("console").hidden, false);
  assert.equal(h.get("submit").disabled, true);
  await h.click("submit");
  assert.equal(h.calls.some((call) => call.path.endsWith("/submit")), false);
});

test("each queue state renders safe actions while completed output stays explicitly unapproved", async () => {
  for (const [status, expected] of [["Queued", "Renew dispatch authority"], ["Processing", "Cancel job"], ["Failed", "Retry processing"], ["Completed", "View original"]]) {
    const job = { id: "job", tmdb_id: 777, status, attempts: 1, can_recover_infrastructure: status === "Failed", input_sha256: "c".repeat(64), result_revision: "revision", submitted_by: "Maintainer" };
    const h = harness(() => ({ ...listed, people: [{ ...person, job }] }));
    h.ui.authorization(verified); await h.click("open");
    assert.ok(all(h.get("rows").children[0]).some((item) => item.textContent === expected), status);
    if (status === "Completed") assert.ok(all(h.get("rows").children[0]).some((item) => item.textContent.includes("Approval is pending")));
  }
});

test("out-of-date inventory responses cannot restore a closed or unauthorized console", async () => {
  let resolve;
  const h = harness(() => new Promise((done) => { resolve = done; }));
  h.ui.authorization(verified);
  const opening = h.click("open");
  h.ui.authorization({ state: "membership_denied" });
  resolve(listed); await opening;
  assert.equal(h.get("console").hidden, true);
  assert.equal(h.get("rows").children.length, 0);
});

test("exhausted inputs offer no retry that would exceed the preserved worker contract", async () => {
  const h = harness(() => ({ ...listed, people: [{ ...person, job: { id: "job", status: "Failed", attempts: 3 } }] }));
  h.ui.authorization(verified); await h.click("open");
  const children = all(h.get("rows").children[0]);
  assert.equal(children.some((item) => item.textContent === "Retry exact input"), false);
  assert.ok(children.some((item) => item.textContent.includes("Processing needs attention")));
});

test("only maintainers can explicitly confirm a separate infrastructure recovery job", async () => {
  const job = { id: "job", status: "Failed", attempts: 3, input_sha256: "a".repeat(64), can_recover_infrastructure: true };
  const h = harness(() => ({ ...listed, people: [{ ...person, job }] }));
  h.ui.authorization(verified); await h.click("open");
  const recover = all(h.get("rows").children[0]).find((item) => item.textContent === "Retry processing");
  assert.ok(recover);
  h.context.window.ConfirmDialog.show = async () => false;
  await recover.events.click();
  assert.equal(h.calls.some((call) => call.path.endsWith("/recover-infrastructure-failure")), false);
  h.context.window.ConfirmDialog.show = async () => true;
  await recover.events.click();
  const call = h.calls.find((item) => item.path.endsWith("/recover-infrastructure-failure"));
  assert.deepEqual(JSON.parse(call.options.body), { input_sha256: "a".repeat(64), confirmation: "infrastructure_failure" });
  const contributor = harness(() => ({ ...listed, people: [{ ...person, job }] }));
  contributor.ui.authorization({ ...verified, maintainer: false }); await contributor.click("open");
  assert.equal(all(contributor.get("rows").children[0]).some((item) => item.textContent === "Retry processing"), false);
});

test("previous jobs are expandable history without old job actions", async () => {
  const current = { id: "current", tmdb_id: 777, status: "Processing", attempts: 1 };
  const old = { id: "previous", tmdb_id: 777, status: "Failed", created: 1700000000 };
  const h = harness((path) => path === "/api/people/tmdb-777/processing" ? { jobs: [current, old] } : path === "/api/people/jobs/previous/history" ? { events: [{ occurred: 1700000000, event: "lease_expired", actor: "Verified operator" }] } : { ...listed, people: [{ ...person, job: current }] });
  h.ui.authorization(verified); await h.click("open");
  const card = h.get("rows").children[0];
  await all(card).find((item) => item.textContent === "Load previous jobs").events.click();
  await all(card).find((item) => item.textContent === "Load technical events").events.click();
  assert.ok(all(card).some((item) => item.textContent.includes("lease expired")));
  assert.equal(all(card).filter((item) => item.textContent === "Cancel job").length, 1);
});

test("strict-source choice is reviewed server-side and changing it invalidates an earlier review", async () => {
  const h = harness((path) => path.endsWith("/review") ? reviewed : listed);
  h.ui.authorization(verified); await h.click("open"); await h.click("select-page");
  h.get("mode").value = "strict_source";
  await h.click("review");
  assert.equal(JSON.parse(h.calls.at(-1).options.body).processing_mode, "strict_source");
  h.get("mode").value = "automatic_recovery";
  h.get("mode").events.change();
  assert.equal(h.get("review-panel").hidden, true);
  assert.equal(h.get("submit").disabled, true);
});

test("result review explains substitution and shows exact sources, candidate QA and output previews", async () => {
  const original = { sha256: "a".repeat(64), provenance: { kind: "submitted", tmdb_id: 777 } };
  const selected = { sha256: "b".repeat(64), provenance: { kind: "tmdb", tmdb_id: 777, path: "/different.jpg" } };
  const result = { tmdb_id: 777, outcome: "succeeded", source_changed: true, original_source: original, selected_source_sha256: selected.sha256, sources: [original, selected], revision: "exact-revision", approval_binding: { selected_source_sha256: selected.sha256 }, outputs: { original: { sha256: "c".repeat(64) }, transparent: { sha256: "d".repeat(64) } }, candidate_evaluations: [{ source_sha256: original.sha256, decision: "rejected", reason: "head_chop", qa: { head_chop: "failed", face_crop: "unavailable" } }, { source_sha256: selected.sha256, decision: "accepted", reason: "qa_passed", qa: { head_chop: "passed" } }] };
  const h = harness((path) => path.endsWith("/review") ? result : { ...listed, people: [{ ...person, job: { id: "job", status: "Completed", attempts: 1 } }] });
  h.ui.authorization(verified); await h.click("open");
  const card = h.get("rows").children[0];
  await all(card).find((item) => item.textContent === "Review processing evidence").events.click();
  const content = all(card);
  assert.ok(content.some((item) => item.textContent.includes("replaced the submitted photograph")));
  assert.ok(content.some((item) => item.textContent.includes("head chop after background removal: failed")));
  assert.ok(content.some((item) => item.textContent.includes("report-only): unavailable")));
  assert.ok(content.some((item) => item.textContent === original.sha256));
  assert.ok(content.some((item) => item.textContent === selected.sha256));
  const technical = content.find((item) => item.className === "processing-technical");
  assert.equal(technical.open, undefined);
  for (const suffix of [`sources/${original.sha256}`, `sources/${selected.sha256}`, "outputs/original", "outputs/transparent"]) {
    assert.ok(content.some((item) => item.src === `/api/people/jobs/job/${suffix}`));
  }
  const sourceImage = content.find((item) => item.src === `/api/people/jobs/job/sources/${original.sha256}`);
  const sourceRetry = content.find((item) => item.textContent === "Retry source preview");
  sourceImage.events.error(); assert.equal(sourceRetry.hidden, false);
  sourceRetry.events.click(); assert.equal(sourceRetry.hidden, true);
  assert.equal(sourceImage.src, `/api/people/jobs/job/sources/${original.sha256}`);
  assert.ok(content.some((item) => item.textContent.includes("Any later approval must bind")));
  assert.ok(all(technical).some((item) => item.textContent.includes("exact-revision")));
  assert.ok(content.some((item) => item.textContent.includes("Quality failures: head chop")));
  assert.equal(all(technical).some((item) => item.textContent.includes("Quality failures:")), false);
  assert.equal(h.calls.some((call) => call.path.includes("approve") || call.path.includes("publish")), false);
  const evidence = content.find((item) => item.className === "processing-result-review");
  const savedImage = all(evidence).find((item) => item.src === "/api/people/jobs/job/outputs/transparent");
  await content.find((item) => item.textContent === "Review processing evidence").events.click();
  assert.equal(h.calls.filter((call) => call.path.endsWith("/review")).length, 1);
  assert.equal(all(evidence).find((item) => item.src === "/api/people/jobs/job/outputs/transparent"), savedImage);
});

test("output viewer opens both same-origin artifacts and closes without changing review state", async () => {
  const result = { tmdb_id: 777, outcome: "succeeded", source_changed: false, sources: [], candidate_evaluations: [], outputs: { original: { sha256: "a".repeat(64) }, transparent: { sha256: "b".repeat(64) } } };
  const h = harness((path) => path.endsWith("/review") ? result : { ...listed, people: [{ ...person, job: { id: "job", status: "Completed" } }] });
  h.ui.authorization(verified); await h.click("open"); await h.click("select-page");
  h.get("query").value = "preserved filter";
  const card = h.get("rows").children[0];
  await all(card).find((item) => item.textContent === "Review processing evidence").events.click();
  const grid = all(card).find((item) => item.className === "processing-output-grid");
  for (const kind of ["original", "transparent"]) {
    const preview = all(grid).find((item) => item["aria-label"] === `Enlarge ${kind === "original" ? "Original JPEG" : "Transparent PNG"}`);
    assert.equal(preview.children[0].src, `/api/people/jobs/job/outputs/${kind}`);
    preview.events.click();
    assert.equal(h.get("image-viewer").open, true);
    assert.equal(h.get("image-full").src, `/api/people/jobs/job/outputs/${kind}`);
    assert.equal(h.get("image-close").focused, true);
    if (kind === "original") h.get("image-close").events.click();
    else h.get("image-viewer").events.cancel({ preventDefault() {} }); // Native dialog Escape event.
    assert.equal(h.get("image-viewer").open, false);
  }
  assert.match(all(grid).find((item) => item["aria-label"] === "Enlarge Transparent PNG").className, /checkerboard/);
  assert.equal(h.get("query").value, "preserved filter");
  assert.equal(h.get("count").textContent, "1 selected");
  assert.equal(h.get("rows").children[0], card);
  assert.equal(all(card).some((item) => item.tag === "a" && item.textContent.startsWith("View ")), false);
});

test("missing or failed output previews show a message and allow retry", async () => {
  const result = { tmdb_id: 777, outcome: "succeeded", sources: [], candidate_evaluations: [], outputs: { original: { sha256: "a".repeat(64) } } };
  const h = harness((path) => path.endsWith("/review") ? result : { ...listed, people: [{ ...person, job: { id: "job", status: "Completed" } }] });
  h.ui.authorization(verified); await h.click("open");
  const card = h.get("rows").children[0];
  await all(card).find((item) => item.textContent === "Review processing evidence").events.click();
  const grid = all(card).find((item) => item.className === "processing-output-grid");
  assert.ok(all(grid).some((item) => item.textContent === "No output image."));
  const image = all(grid).find((item) => item.tag === "img");
  const retry = all(grid).find((item) => item.textContent === "Retry preview");
  image.events.error(); assert.equal(retry.hidden, false);
  retry.events.click(); assert.equal(retry.hidden, true);
  assert.equal(image.src, "/api/people/jobs/job/outputs/original");
  all(grid).find((item) => item["aria-label"] === "Enlarge Original JPEG").events.click();
  h.get("image-full").events.error();
  assert.equal(h.get("image-error").hidden, false);
});

test("quality exhaustion explains the original and TMDb alternate without selecting defective output", async () => {
  const original = { sha256: "a".repeat(64), provenance: { kind: "submitted" } };
  const alternate = { sha256: "b".repeat(64), provenance: { kind: "tmdb" } };
  const result = { tmdb_id: 2850588, outcome: "exhausted", original_source: original, sources: [original, alternate], outputs: {}, candidate_evaluations: [original, alternate].map((photo) => ({ source_sha256: photo.sha256, decision: "rejected", reason: "head_chop", qa: { head_chop: "failed" } })) };
  const h = harness((path) => path.endsWith("/review") ? result : { ...listed, people: [{ ...person, job: { id: "job", status: "Requires review" } }] });
  h.ui.authorization(verified); await h.click("open");
  const card = h.get("rows").children[0];
  await all(card).find((item) => item.textContent === "Review processing evidence").events.click();
  const texts = all(card).map((item) => item.textContent);
  assert.ok(texts.some((s) => s.includes("Original photograph — rejected") && s.includes("top edge")));
  assert.ok(texts.some((s) => s.includes("Alternative TMDb photograph — rejected") && s.includes("top edge")));
  assert.ok(texts.some((s) => s.includes("no defective output was selected")));
  assert.equal(all(card).some((item) => item["aria-label"]?.startsWith("Enlarge")), false);
});

test("quality exhaustion offers review evidence rather than infrastructure retry or defective output", async () => {
  const h = harness(() => ({ ...listed, people: [{ ...person, job: { id: "job", status: "Requires review", attempts: 1 } }] }));
  h.ui.authorization(verified); await h.click("open");
  const children = all(h.get("rows").children[0]);
  assert.ok(children.some((item) => item.textContent === "Review processing evidence"));
  assert.equal(children.some((item) => item.textContent === "Retry exact input" || item.textContent === "View original"), false);
});


test("processing offers TMDb selection without a local file input", async () => {
  const h = harness(() => listed);
  h.ui.authorization(verified); await h.click("open");
  const card = h.get("rows").children[0];
  assert.ok(all(card).some((item) => item.textContent === "Choose a TMDb photograph"));
  assert.equal(all(card).some((item) => item.tag === "input" && item.type === "file"), false);
});

test("rejecting a completed result is confirmed, revision-bound and leaves replacement to review", async () => {
  let rejected = false;
  const revision = "a".repeat(64);
  const h = harness((path) => {
    if (path.endsWith("/reject")) { rejected = true; return { rejected: true }; }
    return { ...listed, people: [{ ...person, job: { id: "job", status: "Completed", attempts: 1, result_revision: revision, rejected } }] };
  });
  h.ui.authorization(verified); await h.click("open");
  const control = all(h.get("rows").children[0]).find((item) => item.textContent === "Reject result and choose another photo");
  h.context.window.ConfirmDialog.show = async () => false;
  await control.events.click();
  assert.equal(h.calls.some((call) => call.path.endsWith("/reject")), false);
  h.context.window.ConfirmDialog.show = async () => true;
  await control.events.click();
  const call = h.calls.find((item) => item.path.endsWith("/reject"));
  assert.deepEqual(JSON.parse(call.options.body), { revision });
  assert.equal(h.calls.some((item) => item.path.endsWith("/submit")), false);
  const contents = all(h.get("rows").children[0]);
  assert.ok(contents.some((item) => item.textContent.includes("Rejected for replacement")));
  assert.equal(contents.some((item) => item.textContent === "Reject result and choose another photo"), false);
});

test("unclaimed summary shows server count and toggles back to all while preserving search and source", async () => {
  const counts = { all: 90, Unclaimed: 38, "Ready to process": 4 };
  const h = harness(() => ({ ...listed, counts }));
  h.get("query").value = "Person"; h.get("source").value = "profile";
  h.ui.authorization(verified); await h.click("open");
  assert.equal(h.get("count-unclaimed").textContent, "38");
  await h.click("unclaimed");
  assert.equal(h.get("unclaimed")["aria-pressed"], "true");
  assert.equal(h.get("all")["aria-pressed"], "false");
  assert.match(h.calls.at(-1).path, /q=Person&claim=unclaimed&status=all&source=profile/);
  await h.click("unclaimed");
  assert.equal(h.get("unclaimed")["aria-pressed"], "false");
  assert.equal(h.get("all")["aria-pressed"], "true");
  assert.match(h.calls.at(-1).path, /q=Person&claim=all&status=all&source=profile/);
});

test("status summaries toggle off and All requests clears Unclaimed without clearing search", async () => {
  const h = harness(() => listed);
  h.get("query").value = "Fina";
  h.ui.authorization(verified); await h.click("open");
  await h.click("completed");
  assert.equal(h.get("completed")["aria-pressed"], "true");
  await h.click("completed");
  assert.equal(h.get("all")["aria-pressed"], "true");
  assert.match(h.calls.at(-1).path, /q=Fina&claim=all&status=all/);
  await h.click("unclaimed"); await h.click("all");
  assert.equal(h.get("unclaimed")["aria-pressed"], "false");
  assert.match(h.calls.at(-1).path, /q=Fina&claim=all&status=all/);
});

test("publication controls expose confirmation and per-repository PR status", () => {
  const template = readFileSync("logscan_web/templates/_people_processing.html", "utf8");
  assert.match(template, /id="processing-publish-selected"/);
  assert.match(template, /id="processing-publish-all"/);
  assert.match(source, /\/api\/people\/publications\/plan/);
  assert.match(source, /Publish selected artwork/);
  assert.match(source, /PRs awaiting merge/);
  assert.match(source, /Partially merged/);
  assert.match(source, /Retry publication/);
  assert.match(source, /github\.com\/\$\{target\.repository\}\/pull/);
});

test("publication attention keeps processing milestones and retries only the existing publication", async () => {
  let retried = false;
  const workflow = "Publication needs attention";
  const job = { id: "job", status: "Completed", approved: true, publication_status: "needs_attention" };
  const h = harness((path) => {
    if (path.endsWith("/pub1/retry")) { retried = true; return {}; }
    if (path.endsWith("/job/publication")) return { publication: {
      id: "pub1", status: "needs_attention", error: "publication_member_unavailable",
      targets: {
        original: { state: "merged_verified", repository: "Kometa-Team/People-Images-1500", receipt: { pr: 23 }, batch: { id: "jpeg-batch", status: "done", pr: 23 } },
        transparent: { state: "pending", repository: "Kometa-Team/People-Images-transparent-1500", batch: { id: "png-batch", status: "split", error: "publication_member_unavailable" } },
      },
    } };
    return { ...listed, counts: { Failed: 0, [workflow]: retried ? 0 : 1 }, people: retried ? [] : [{ ...person, workflow, job }] };
  });
  h.ui.authorization(verified);
  await h.click("open");
  await h.click("publication-attention");
  assert.equal(h.get("count-failed").textContent, "0");
  assert.equal(h.get("count-publication-attention").textContent, "1");
  assert.match(h.calls.at(-1).path, /status=Publication\+needs\+attention/);
  const find = (label) => all(h.get("rows")).find((item) => item.textContent === label);
  const timeline = all(h.get("rows")).find((item) => item.children[0]?.textContent === "View workflow");
  assert.equal(timeline.open, false);
  const steps = timeline.children[1].children;
  for (const label of ["Processing", "Awaiting review", "Approved", "Ready to publish"]) {
    assert.equal(steps.find((step) => step.children[0].textContent === label).className, "done");
  }
  const processing = steps.find((step) => step.children[0].textContent === "Processing");
  assert.equal(processing.children[1].textContent, "AI worker");
  const active = steps.find((step) => step["aria-current"] === "step");
  assert.equal(active.className, "blocked");
  assert.deepEqual(active.children.map((item) => item.textContent), ["GitHub Publishing", "Needs attention"]);
  assert.ok(find("Needs attention"));
  assert.ok(find("Open publication status to see which target needs attention."));
  for (const label of ["Retry processing", "Choose a TMDb photograph", "Reject result and choose another photo", "Publish"]) assert.equal(find(label), undefined);
  await find("Show publication status").events.click();
  const details = all(h.get("rows"));
  assert.ok(details.some((item) => item.textContent.includes("Batch png-batch · Replanned")));
  assert.ok(details.some((item) => item.textContent.includes("Check the paired repository target")));
  assert.ok(details.some((item) => item.textContent.includes("Original JPEG · Merge verified")));
  assert.equal(details.find((item) => item.textContent === " PR #23").href, "https://github.com/Kometa-Team/People-Images-1500/pull/23");
  const retry = find("Retry publication");
  h.context.window.ConfirmDialog.show = async () => false;
  await retry.events.click();
  assert.equal(retried, false);
  h.context.window.ConfirmDialog.show = async () => true;
  await retry.events.click();
  const posts = h.calls.filter((call) => call.options.method === "POST");
  assert.deepEqual(posts.map((call) => call.path), ["/api/people/publications/pub1/retry"]);
  assert.deepEqual(JSON.parse(posts[0].options.body), { confirmation: "retry" });
  assert.equal(h.get("count-publication-attention").textContent, "0");
});

test("publication requires confirmation and submits the approved revision", async () => {
  const job = { id: "job777", tmdb_id: 777, name: "Verified Person", status: "Completed", approved: true, result_revision: "a".repeat(64) };
  const h = harness((path) => path === "/api/people/publications/plan" ? { eligible: 1, pr_count: 2, repositories: {}, exclusions: [], fingerprint: "preview" }
    : path === "/api/people/publications/confirm" ? { authorized: 1, pr_count: 2 }
    : path.endsWith("/publication") ? { publication: { id: "pub1", status: "queued", targets: {} } }
    : { ...listed, people: [{ ...person, workflow: "Approved / Ready to publish", job }] });
  h.ui.authorization(verified); await h.click("open");
  const card = h.get("rows").children[0];
  const publish = all(card).find((item) => item.textContent === "Publish");
  assert.ok(publish);
  h.context.window.ConfirmDialog.show = async () => false; await publish.events.click();
  assert.equal(h.calls.some((call) => call.path === "/api/people/publications/confirm"), false);
  assert.equal(h.calls.some((call) => call.path === "/api/people/publications/plan"), true);
  h.context.window.ConfirmDialog.show = async () => true; await publish.events.click();
  const sent = JSON.parse(h.calls.find((call) => call.path === "/api/people/publications/confirm").options.body);
  assert.deepEqual(sent.selection.jobs, [{ job_id: job.id, revision: job.result_revision }]);
  assert.equal(sent.fingerprint, "preview");
  assert.ok(all(card).some((item) => item.textContent === "Queued for publisher"));
});

test("Publish all previews automatic repository batches and confirms the same plan", async () => {
  const preview = { eligible: 267, pr_count: 6, repositories: { original: { repository: "example/original", batches: [
    { files: 100, bytes: 1000, paths: ["V/Images/Example.jpg"] },
  ] } }, exclusions: [], fingerprint: "all-preview" };
  let batchStatus = "queued";
  const h = harness((path) => path === "/api/people/publications/plan" ? preview
    : path === "/api/people/publications/confirm" ? { authorized: 267, pr_count: 6 }
    : path.startsWith("/api/people/publications/batches?") ? { page: 1, total_pages: 1, total: 1, batches: [
      { id: "batch-one", repository: "example/original", status: batchStatus, verified: 0, people: 100 },
    ] } : { ...listed, counts: { Publishing: 267, Published: 2 } });
  h.ui.authorization(verified); await h.click("open");
  h.context.window.ConfirmDialog.show = async ({message}) => { assert.match(message, /267 .*6 planned artwork PRs/); return true; };
  await h.click("publish-all");
  const planned = JSON.parse(h.calls.find((call) => call.path.endsWith("/publications/plan")).options.body);
  const confirmed = JSON.parse(h.calls.find((call) => call.path.endsWith("/publications/confirm")).options.body);
  assert.deepEqual(planned, { all: true });
  assert.deepEqual(confirmed, { selection: { all: true }, fingerprint: "all-preview" });
  assert.match(h.get("message").textContent, /267 queued for publication/);
  assert.equal(h.get("count-publishing").textContent, "267");
  assert.equal(h.get("count-published").textContent, "2");
  assert.match(h.get("batch-rows").children[0].children[0].textContent, /Queued/);
  batchStatus = "publishing";
  await h.refreshCounts();
  assert.match(h.get("batch-rows").children[0].children[0].textContent, /Publishing/);
  await h.click("publishing");
  assert.match(h.calls.at(-1).path, /status=Publishing/);
});

test("267 filtered approved People can be selected and previewed together", async () => {
  const ids = Array.from({ length: 267 }, (_, index) => index + 1);
  const h = harness((path) => path.includes("select_all=1") ? { ids, total: ids.length }
    : path === "/api/people/publications/plan" ? { eligible: ids.length, pr_count: 6, repositories: {}, exclusions: [], fingerprint: "selected-preview" }
    : path === "/api/people/publications/confirm" ? { authorized: ids.length, pr_count: 6 }
    : path.startsWith("/api/people/publications/batches?") ? { page: 1, total_pages: 1, total: 0, batches: [] } : listed);
  h.ui.authorization(verified); await h.click("open"); await h.click("approved"); await h.click("select-all");
  assert.match(h.get("count").textContent, /267 selected/);
  assert.equal(h.get("claim-selected").disabled, true);
  h.context.window.ConfirmDialog.show = async () => true;
  await h.click("publish-selected");
  const sent = JSON.parse(h.calls.find((call) => call.path.endsWith("/publications/confirm")).options.body);
  assert.deepEqual(sent, { selection: { person_ids: ids }, fingerprint: "selected-preview" });
});


test("batch history stays paged with GitHub links and details while active batches refresh", async () => {
  const pollingRequests = (calls) => calls.filter(({path}) => path.startsWith("/api/people/publications/batches?"));
  const h = harness((path) => {
    if (!path.startsWith("/api/people/publications/batches?")) return listed;
    const query = new URLSearchParams(path.split("?")[1]);
    const page = Number(query.get("page"));
    const active = query.get("view") === "active";
    return { page, total_pages: active ? 1 : 2, total: active ? 1 : 11, batches: [{
      id: "batch-" + page, kind: "transparent", repository: "example/transparent",
      status: active ? "closed" : "done", verified: active ? 0 : 5, people: 5,
      pr: page + 10, issues: active ? [{ path: "A/a.png", code: "pull_request_closed" }] : [],
    }] };
  });
  h.ui.authorization(verified); await h.click("open"); await h.click("publication-batches");
  assert.equal(h.get("batch-active")["aria-pressed"], "true");
  assert.ok(all(h.get("batch-rows")).some((item) => item.textContent.includes("pull_request_closed")));
  await h.click("batch-history");
  await h.click("batch-next");
  assert.equal(h.get("batch-history")["aria-pressed"], "true");
  assert.equal(h.get("batch-next").disabled, true);
  assert.match(h.get("batch-page").textContent, /Page 2 of 2/);
  const link = all(h.get("batch-rows")).find((item) => item.tag === "a");
  assert.equal(link.href, "https://github.com/example/transparent/pull/12");
  const before = pollingRequests(h.calls).length;
  await h.refreshCounts();
  assert.equal(pollingRequests(h.calls).length, before);
  assert.match(h.get("batch-page").textContent, /Page 2 of 2/);
  await h.click("batch-prev");
  assert.match(h.get("batch-page").textContent, /Page 1 of 2/);
  await h.click("publication-batches");
  assert.equal(h.get("batch-progress").hidden, true);
});
