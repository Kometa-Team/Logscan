const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { test } = require("node:test");
const vm = require("node:vm");

const source = readFileSync("logscan_web/static/people.js", "utf8");
const context = vm.createContext({ document: { createElement: (tag) => ({
  tag, children: [], textContent: "", hidden: false,
  append(...children) { this.children.push(...children); },
}) } });
vm.runInContext(source.slice(source.indexOf("function styleAvailability("), source.indexOf("function addPerson(")), context);
vm.runInContext(source.slice(source.indexOf("function sourceBadges("), source.indexOf("function styleAvailability(")), context);

for (const [name, primary, transparent, summary] of [
  ["primary-only missing", "missing", "present", "Source availability: 1 missing"],
  ["transparent-only missing", "present", "missing", "Source availability: 1 missing"],
  ["both missing", "missing", "missing", "Source availability: 2 missing"],
  ["both available", "present", "present", "Both source images available"],
  ["both unknown", "unknown", "unknown", "Source verification pending"],
  ["one unknown", "present", "unknown", "Source verification pending"],
  ["unknown and verified missing", "unknown", "missing", "Source availability: 1 missing"],
]) {
  test(`Source availability shows only canonical outputs: ${name}`, () => {
    const person = { people_image_status: "complete", style_availability: {
      primary: { label: "Primary", status: primary, required: true },
      bw: { label: "BW", status: "missing", required: true },
      signature: { label: "Signature", status: "unknown" },
      transparent: { label: "Transparent", status: transparent, required: true },
    } };
    const before = JSON.stringify(person);
    const detail = context.styleAvailability(person);
    assert.equal(detail.tag, "details");
    assert.equal(detail.children[0].textContent, summary);
    const entries = detail.children[1].children;
    assert.equal(entries.length, 2);
    const labels = { present: "Available", missing: "Missing", unknown: "Unknown" };
    assert.equal(entries[0].textContent, `Original JPEG (1000×1500): ${labels[primary]}`);
    assert.equal(entries[1].textContent, `Transparent PNG (1000×1500): ${labels[transparent]}`);
    assert.equal(entries[0].title, "People-Images-1500");
    assert.equal(entries[1].title, "People-Images-transparent-1500");
    assert.equal(JSON.stringify(person), before); // Historical inventory data is untouched.
  });
}

test("missing canonical inventory stays Unknown and keeps its safe explanation", () => {
  const detail = context.styleAvailability({ people_image_status: "complete", style_availability: { primary: { status: "unknown", reason: "Inventory unavailable" }, bw: { status: "present" } } });
  assert.equal(detail.children[0].textContent, "Source verification pending");
  assert.equal(detail.children[1].children[0].textContent, "Original JPEG (1000×1500): Unknown — Inventory unavailable");
  assert.equal(detail.children[1].children[1].textContent, "Transparent PNG (1000×1500): Unknown");
  assert.equal(context.styleAvailability({}).hidden, true);
});

test("pending verification does not claim artwork is confirmed missing", () => {
  const badges = context.sourceBadges(["missing"], [], [], [], null, "pending_verification");
  assert.equal(badges.children[0].textContent, "Kometa verification pending");
  assert.match(badges.children[0].title, /Kometa repository.*retries automatically/);
});

test("log image previews have a source label and lookup failures do not claim absence", () => {
  const images = [];
  const rendering = vm.createContext({ addImage: (...args) => images.push(args) });
  vm.runInContext(source.slice(source.indexOf("function addTmdbImage("), source.indexOf("function addPerson(")), rendering);
  const image = { preview_url: "https://image.tmdb.org/t/p/w342/profile.jpg" };
  rendering.addTmdbImage({}, { name: "Bruce Langley", tmdb_image: image, tmdb_image_source: "log", tmdb_image_status: "available" });
  assert.equal(images[0][1], image);
  assert.equal(images[0][2], "TMDb image from log");
  rendering.addTmdbImage({}, { tmdb_image_status: "unknown" });
  assert.equal(images[1][3], "TMDb preview unavailable");
  rendering.addTmdbImage({}, { tmdb_image_status: "missing" });
  assert.equal(images[2][3], "No current TMDb image");
});

function searchHarness(responses) {
  class Element {
    constructor(tag) {
      this.tag = tag; this.children = []; this.events = {}; this.dataset = {}; this.attributes = {};
      this.classList = { add: () => {} };
    }
    append(...children) { this.children.push(...children); }
    replaceChildren(...children) { this.children = children; }
    setAttribute(key, value) { this.attributes[key] = value; }
    addEventListener(key, callback) { this.events[key] = callback; }
    focus(options) { this.focusOptions = options; this.focusCount = (this.focusCount || 0) + 1; }
    blur() { this.blurred = true; }
    scrollIntoView(options) { this.scrollOptions = options; this.scrollCount = (this.scrollCount || 0) + 1; }
  }
  const ids = Object.fromEntries(["poster-search", "poster-search-input", "poster-search-status", "poster-search-choices", "poster-search-result", "poster-search-notice", "poster-search-notice-message", "poster-search-notice-view", "poster-search-notice-dismiss", "people-authorization", "people-authorization-message", "people-reauthorize"].map((id) => [id, new Element("div")]));
  ids["poster-search"].dataset.csrf = "server-token";
  const calls = [];
  const sandbox = vm.createContext({
    document: { createElement: (tag) => new Element(tag), createTextNode: (text) => text, querySelector: (selector) => ids[selector.slice(1)] },
    window: {}, URLSearchParams,
    fetch: async (...args) => {
      calls.push(args);
      const next = await responses.shift();
      return { ok: !next.error, json: async () => next };
    },
  });
  vm.runInContext(readFileSync("logscan_web/static/people_images.js", "utf8"), sandbox);
  vm.runInContext("const { imageCard, noImage, googleImageSearchTile } = window.PeopleImages; const gallery = document.createElement('div'); const actionsEnabled = false;", sandbox);
  vm.runInContext(source.slice(source.indexOf("function addImage("), source.indexOf("function styleAvailability(")), sandbox);
  vm.runInContext(source.slice(source.indexOf("function styleAvailability("), source.indexOf("function pageLink(")), sandbox);
  vm.runInContext(readFileSync("logscan_web/static/people_search.js", "utf8"), sandbox);
  return { ids, calls, sandbox, async search(value) {
    ids["poster-search-input"].value = value;
    ids["poster-search"].events.submit({ preventDefault() {} });
    await new Promise(setImmediate);
  } };
}

function descendants(element, predicate) {
  return [element, ...(element.children || []).flatMap((child) => typeof child === "object" ? descendants(child, predicate) : [])].filter(predicate);
}

test("People cards show truthful workflow steps without legacy actions", () => {
  const h = searchHarness([]);
  const base = { ownership_visible: true, is_owner: true, owner: { name: "Owner" } };
  const cases = [
    [undefined, "Claimed — awaiting processing", "Process"],
    ["queued", "Queued for worker", "Process"], ["leased", "Processing", "Process"],
    ["requires_review", "Requires QA intervention", "Review"], ["processed", "Awaiting human review", "Review"],
    ["approved", "Approved — awaiting publication", "Publish"], ["dead", "Processing failed", "Process"],
    ["approval_integrity_failed", "Approval needs attention", "Review"],
    ["publication_needs_attention", "GitHub Publishing · Needs attention", "Publish"],
    ["publication_partially_merged", "Partially merged on GitHub", "Publish"],
    ["publication_published", "Published on GitHub", "Publish"],
  ];
  for (const [status, label, step] of cases) {
    const view = h.sandbox.workflowDisplay({ ...base, processing_status: status });
    assert.equal(view.children[0].textContent, label);
    assert.equal(view.children[2].children.find((item) => item.attributes["aria-current"] === "step").textContent, step);
  }
  assert.equal(h.sandbox.workflowDisplay({ people_image_status: "complete" }).children[0].textContent, "Existing artwork available");
  assert.equal(h.sandbox.workflowDisplay({ ownership_visible: true, owner: null }).children[0].textContent, "Unclaimed");
  assert.equal(h.sandbox.workflowDisplay({}).children[0].textContent, "Sign in to view workflow");
  for (const legacy of ["Mark complete", "Flag for review", "Exclude this person", "runAction("]) assert.equal(source.includes(legacy), false);
  const css = readFileSync("logscan_web/static/styles.css", "utf8");
  assert.match(css, /people-card-workflow-steps\s*\{[^}]*flex-wrap:\s*wrap/);
});

test("a request missing its TMDb photograph does not offer claiming", () => {
  const h = searchHarness([]);
  const person = { tmdb_id: 84840, ownership_visible: true, owner: null, can_claim: true, tmdb_image_status: "missing" };
  const controls = h.sandbox.ownershipControls(person);
  assert.equal(descendants(controls, (node) => node.textContent === "Claim work").length, 0);
  assert.equal(descendants(controls, (node) => node.textContent === "Unclaim work").length, 0);
  assert.match(h.sandbox.workflowDisplay(person).children[1].textContent, /photograph on TMDb before claiming/);
});

test("membership diagnostics offer reauthorization without enabling claims or accepting a remote link", () => {
  const ids = Object.fromEntries(["people-authorization", "people-authorization-message", "people-reauthorize"].map((id) => [id, { hidden: false, textContent: "", href: "/support/authorize?next=/people" }]));
  const sandbox = vm.createContext({ document: { querySelector: (selector) => ids[selector.slice(1)] } });
  vm.runInContext(source.slice(source.indexOf("function updatePeopleAuthorization("), source.indexOf("function styleAvailability(")), sandbox);
  for (const state of ["anonymous", "verified", "reauthorization_required", "membership_denied", "service_unavailable", "credential_storage_unavailable"]) {
    sandbox.updatePeopleAuthorization({ state, message: "<private-looking text>", reauthorize_url: "https://evil.invalid" });
    assert.equal(ids["people-authorization"].hidden, ["anonymous", "verified"].includes(state));
    assert.equal(ids["people-reauthorize"].hidden, state !== "reauthorization_required");
    assert.equal(ids["people-reauthorize"].href, "/support/authorize?next=/people");
    assert.equal(ids["people-authorization-message"].textContent.startsWith("<private-looking text>"), true);
    if (state === "service_unavailable") assert.match(ids["people-authorization-message"].textContent, /does not change ownership.*Claims are paused/);
  }
});

test("Ownership navigation preserves tag search, selected tags and pagination using enum values only", () => {
  const sandbox = vm.createContext({ URLSearchParams, tagQuery: "TMDb Ready", selectedTags: new Set(["Log Upload"]), ownershipFilter: "mine" });
  vm.runInContext(source.slice(source.indexOf("function filteredParams("), source.indexOf("function updateControls(")), sandbox);
  const params = sandbox.filteredParams(2);
  assert.equal(params.get("ownership"), "mine");
  assert.equal(params.get("tag"), "TMDb Ready");
  assert.equal(params.get("tags"), "Log Upload");
  assert.equal(params.get("page"), "2");
});

test("private Ownership filter choices require verified membership in the UI", () => {
  const filter = { options: ["all", "unclaimed", "mine", "others"].map((value) => ({ value })) };
  const ids = { "#people-authorization": {}, "#people-authorization-message": {}, "#people-reauthorize": {}, "#people-verify-retry": {}, "#ownership-filter": filter };
  const sandbox = vm.createContext({ document: { querySelector: (selector) => ids[selector] } });
  vm.runInContext(source.slice(source.indexOf("function updatePeopleAuthorization("), source.indexOf("function styleAvailability(")), sandbox);
  for (const state of ["anonymous", "verifying", "service_unavailable", "membership_denied", "verified"]) {
    sandbox.updatePeopleAuthorization({ state });
    assert.equal(filter.options[0].disabled, false);
    assert.equal(filter.options[1].disabled, state !== "verified");
  }
});

test("request-time authorization failures expose the verify link in the existing People UI", async () => {
  const harness = searchHarness([{ people: [searchPerson("incomplete")] }, { error: "Verify your membership", authorization: { state: "reauthorization_required", message: "Sign in again" } }]);
  await harness.search("777");
  const button = descendants(harness.ids["poster-search-result"], (node) => node.textContent === "Request poster")[0];
  await button.events.click();
  assert.equal(harness.ids["people-authorization"].hidden, false);
  assert.equal(harness.ids["people-reauthorize"].hidden, false);
  assert.equal(button.disabled, false);
});

test("claim controls send only CSRF and the canonical item, and failures preserve ownership", async () => {
  const harness = searchHarness([{ owner: { name: "Owner" }, ownership_visible: true }, { error: "Already claimed" }]);
  const alerts = [];
  harness.sandbox.alert = (message) => alerts.push(message);
  const controls = harness.sandbox.ownershipControls({ tmdb_id: 777, ownership_visible: true, can_claim: true });
  const button = controls.children[1];
  await button.events.click();
  assert.equal(controls.children[0].textContent, "Your claim");
  assert.equal(controls.children[0].children[0].attributes["aria-hidden"], "true");
  assert.equal(button.hidden, true);
  assert.equal(harness.calls[0][0], "/api/people/tmdb-777/claim");
  assert.equal(harness.calls[0][1].body, "{}");
  assert.equal(harness.calls[0][1].headers["X-CSRF-Token"], "server-token");
  const racing = harness.sandbox.ownershipControls({ tmdb_id: 777, ownership_visible: true, can_claim: true });
  await racing.children[1].events.click();
  assert.equal(racing.children[0].textContent, "Ownership verification required");
  assert.equal(racing.children[1].disabled, false);
  assert.deepEqual(alerts, ["Already claimed"]);
  const owned = harness.sandbox.ownershipControls({ ownership_visible: true, owner: { name: "<script>Other</script>" } });
  assert.equal(owned.children.length, 1);
  assert.equal(owned.children[0].textContent, "Claimed by <script>Other</script>");
});

test("anonymous and unverified cards hide all ownership even with stale claim fields", () => {
  const harness = searchHarness([]);
  for (const person of [{}, { ownership_visible: false }, { can_claim: true, owner: { name: "Private owner" }, is_owner: true }]) {
    const area = harness.sandbox.ownershipControls(person);
    assert.equal(area.hidden, true);
    assert.equal(area.children.length, 0);
  }
});

for (const role of ["Contributor", "Maintainer"]) {
  test(`verified ${role} sees one compact Unclaimed badge and claim button`, () => {
    const harness = searchHarness([]);
    const area = harness.sandbox.ownershipControls({ ownership_visible: true, can_claim: true });
    assert.equal(area.children[0].hidden, false);
    const button = area.children[1];
    assert.equal(button.textContent, "Claim work");
    assert.match(button.className, /people-claim-button/);
    assert.equal(descendants(area, (node) => node.textContent === "Unclaimed").length, 1);
  });
}

test("verified owner sees request ownership and a subtle decorative check", () => {
  const harness = searchHarness([]);
  const area = harness.sandbox.ownershipControls({ ownership_visible: true, owner: { name: "Owner" }, is_owner: true });
  assert.equal(area.children.length, 1);
  assert.equal(area.children[0].textContent, "Your claim");
  assert.equal(area.children[0].children[0].className, "fa-solid fa-check");
  assert.equal(area.children[0].children[0].attributes["aria-hidden"], "true");
});

test("verified nonowner sees only the claimant display name without claim controls", () => {
  const harness = searchHarness([]);
  const area = harness.sandbox.ownershipControls({ ownership_visible: true, owner: { name: "Another member" }, is_owner: false });
  assert.equal(area.children.length, 1);
  assert.equal(area.children[0].textContent, "Claimed by Another member");
  assert.equal(descendants(area, (node) => node.tag === "button").length, 0);
});

test("successful claim uses its verified response without another ownership verification", async () => {
  const data = { owner: { name: "Member" }, ownership_visible: true, can_claim: false, is_owner: true };
  const h = searchHarness([data]);
  let claimed, retries = 0;
  h.sandbox.window.PeopleOwnership = { claimed: (id, value) => { claimed = { id, value }; }, retry: () => { retries += 1; } };
  const area = h.sandbox.ownershipControls({ tmdb_id: 703, ownership_visible: true, can_claim: true });
  await area.children[1].events.click();
  assert.equal(h.calls.length, 1);
  assert.equal(h.calls[0][0], "/api/people/tmdb-703/claim");
  assert.equal(claimed.id, 703);
  assert.equal(claimed.value, data);
  assert.equal(retries, 0);
});

function searchPerson(status = "incomplete", alreadyAdded = false) {
  return {
    tmdb_id: 777, name: "张子枫 <script>", sources: [], tmdb_person_url: "https://www.themoviedb.org/person/777",
    known_for_department: "Acting", known_for: [{ title: "A known film", url: "https://www.themoviedb.org/movie/123" }],
    tmdb_image: { preview_url: "https://image.tmdb.org/t/p/w342/profile.jpg", download_url: "/api/tmdb/image-download?image_path=/profile.jpg" },
    tmdb_image_status: "available", people_image_status: status, can_add: status === "incomplete", already_added: alreadyAdded,
    style_availability: Object.fromEntries(["primary", "bw", "diiivoy", "diiivoycolor", "rainier", "signature", "transparent"].map((key, index) => [key, {
      label: key, status: status === "pending_verification" ? "unknown" : status === "complete" || index % 2 === 0 ? "present" : "missing",
      image_url: `https://raw.githubusercontent.com/Kometa-Team/People-Images/master/P/Images/${key}.jpg`,
    }])),
  };
}

test("unresolved People cards show the saved lookup reason as text", () => {
  const harness = searchHarness([]);
  const person = { ...searchPerson(), tmdb_id: null, tmdb_person_url: null,
    metadata_tags: ["TMDb unresolved"], tmdb_lookup: { reason: "Review the source log and TMDb candidates. <script>" } };
  const target = vm.runInContext("document.createElement('div')", harness.sandbox);
  harness.sandbox.addPerson(person, target);
  const detail = descendants(target, (node) => node.tag === "p").find((node) => node.textContent === "TMDb ID unresolved");
  assert(detail.children.includes(` · ${person.tmdb_lookup.reason}`));
});

test("unresolved cards offer candidate selection and request the chosen ID for the original record", async () => {
  const harness = searchHarness([
    { choices: [{ tmdb_id: 777, name: "Andy Wilman" }, { tmdb_id: 778, name: "Andy Wilman" }] },
    { people: [searchPerson()] }, { message: "Poster requested" },
  ]);
  let reloads = 0;
  harness.sandbox.window.location = { reload: () => { reloads++; } };
  const target = harness.sandbox.document.createElement("div");
  harness.sandbox.addPerson({ name: "Andy Wylman", original_name: "Andy Wilman", person_key: "name-andy", tmdb_id: null }, target);
  const search = descendants(target, (node) => node.textContent === "Search TMDb matches")[0];
  await search.events.click();
  assert.equal(harness.ids["poster-search-input"].value, "Andy Wilman");
  assert.equal(harness.calls[0][0], "/api/people/search?q=Andy+Wilman");
  assert.equal(harness.ids["poster-search-status"].textContent, "Found 2 TMDb matches for Andy Wylman. Select the correct person below.");
  assert.equal(harness.calls.length, 1);
  await harness.ids["poster-search-choices"].children[0].events.click();
  assert.equal(harness.calls[1][0], "/api/people/search?q=777");
  assert.equal(harness.calls.length, 2);
  const request = descendants(harness.ids["poster-search-result"], (node) => node.textContent === "Request poster")[0];
  await request.events.click();
  assert.deepEqual(JSON.parse(harness.calls[2][1].body), { tmdb_id: 777, source_key: "name-andy" });
  assert.equal(reloads, 1);
});

test("a previously requested candidate can resolve an unresolved card", async () => {
  const harness = searchHarness([{ people: [searchPerson("incomplete", true)] }, { message: "Already requested" }]);
  harness.sandbox.window.location = { reload: () => {} };
  await harness.sandbox.window.PeopleSearch.searchFor({ name: "Andy Wilman", person_key: "name-andy" });
  const request = descendants(harness.ids["poster-search-result"], (node) => node.textContent === "Use this person")[0];
  assert.equal(request.disabled, false);
  await request.events.click();
  assert.deepEqual(JSON.parse(harness.calls[1][1].body), { tmdb_id: 777, source_key: "name-andy" });
});

test("starting a separate manual search clears the original-record association", async () => {
  const harness = searchHarness([{ choices: [] }, { people: [searchPerson()] }, { message: "Poster requested" }]);
  await harness.sandbox.window.PeopleSearch.searchFor({ name: "Andy Wilman", person_key: "name-andy" });
  await harness.search("777");
  const request = descendants(harness.ids["poster-search-result"], (node) => node.textContent === "Request poster")[0];
  await request.events.click();
  assert.deepEqual(JSON.parse(harness.calls[2][1].body), { tmdb_id: 777 });
});

test("search shows progress and brings completed matches into view without opening a mobile keyboard", async () => {
  let finish;
  const harness = searchHarness([new Promise((resolve) => { finish = resolve; })]);
  const pending = harness.sandbox.window.PeopleSearch.searchFor({ name: "Andy Wilman", person_key: "name-andy" });
  const status = harness.ids["poster-search-status"];
  const notice = harness.ids["poster-search-notice"];
  assert.equal(harness.ids["poster-search"].attributes["aria-busy"], "true");
  assert.equal(harness.ids["poster-search-input"].blurred, true);
  assert.equal(harness.ids["poster-search-input"].focusCount, undefined);
  assert.equal(notice.hidden, false);
  assert.match(harness.ids["poster-search-notice-message"].textContent, /Searching TMDb for Andy Wilman/);
  assert.equal(status.scrollCount, 1);
  finish({ choices: [{ tmdb_id: 777, name: "Andy Wilman" }] });
  await pending;
  assert.equal(harness.ids["poster-search"].attributes["aria-busy"], "false");
  assert.match(status.textContent, /Found 1 TMDb match for Andy Wilman/);
  assert.equal(status.scrollCount, 2);
  assert.equal(status.focusCount, 2);
  assert.equal(status.scrollOptions.behavior, "instant");
  assert.equal(status.focusOptions.preventScroll, true);
  assert.equal(harness.ids["poster-search-notice-message"].textContent, status.textContent);
  assert.equal(harness.ids["poster-search-notice-view"].textContent, "View matches");
  // The completion notice remains actionable if the user scrolls away.
  harness.ids["poster-search-notice-view"].events.click();
  assert.equal(status.scrollCount, 3);
  assert.equal(notice.hidden, true);
});

test("no matches, lookup errors and verified results all have visible completion notices", async () => {
  for (const [response, message, action] of [
    [{ choices: [] }, /No people found/, "View search"],
    [{ error: "TMDb unavailable" }, /TMDb unavailable/, "View search"],
    [{ people: [searchPerson()] }, /Poster check complete/, "View result"],
  ]) {
    const harness = searchHarness([response]);
    await harness.search("Andy Wilman");
    assert.match(harness.ids["poster-search-status"].textContent, message);
    assert.equal(harness.ids["poster-search-notice"].hidden, false);
    assert.equal(harness.ids["poster-search-notice-view"].textContent, action);
    assert.equal(harness.ids["poster-search-status"].scrollCount, 2);
    assert.equal(harness.ids["poster-search"].attributes["aria-busy"], "false");
    harness.ids["poster-search-notice-dismiss"].events.click();
    assert.equal(harness.ids["poster-search-notice"].hidden, true);
  }
});

test("an older search cannot replace the current results or steal focus", async () => {
  let finishOld;
  const harness = searchHarness([new Promise((resolve) => { finishOld = resolve; }), { choices: [{ tmdb_id: 778, name: "New person" }] }]);
  const old = harness.sandbox.window.PeopleSearch.searchFor({ name: "Old person", person_key: "name-old" });
  await harness.sandbox.window.PeopleSearch.searchFor({ name: "New person", person_key: "name-new" });
  const status = harness.ids["poster-search-status"];
  const focused = status.focusCount;
  finishOld({ error: "Old error" });
  await old;
  assert.match(status.textContent, /Found 1 TMDb match for New person/);
  assert.equal(status.focusCount, focused);
  assert.equal(harness.ids["poster-search-notice-message"].textContent, status.textContent);
});

test("search reuses the People card with only the TMDb image expanded and two canonical sources collapsed", async () => {
  const person = searchPerson();
  const harness = searchHarness([{ people: [person] }, { message: "Poster requested" }]);
  await harness.search("777");
  const card = harness.ids["poster-search-result"].children[0];
  assert.equal(card.className, "person-card");
  const visibleImages = card.children.find((child) => child.className === "image-row");
  assert.equal(visibleImages.children.length, 1);
  assert.equal(descendants(visibleImages, (node) => node.tag === "img")[0].src, person.tmdb_image.preview_url);
  const sections = descendants(card, (node) => node.tag === "details");
  assert.equal(sections.length, 2);
  assert(sections.every((node) => !node.open));
  const grid = descendants(card, (node) => node.className === "poster-style-gallery")[0];
  assert.equal(grid.children.length, 2);
  assert.equal(descendants(grid, (node) => node.tag === "img").length, 2);
  const previews = descendants(grid, (node) => node.className === "person-image");
  const downloads = descendants(grid, (node) => node.className === "image-download");
  assert.equal(previews.length, 2); assert.equal(downloads.length, 2);
  previews.forEach((preview, index) => assert.equal(preview.href, downloads[index].href));
  assert.equal(descendants(card, (node) => node.tag === "h2")[0].children[0].textContent, person.name);
  const button = descendants(card, (node) => node.textContent === "Request poster")[0];
  await button.events.click();
  assert.equal(button.textContent, "Request recorded"); assert.equal(button.disabled, true);
  const [url, options] = harness.calls[1];
  assert.equal(url, "/api/people/request");
  assert.deepEqual(JSON.parse(options.body), { tmdb_id: 777 });
  assert.equal(options.headers["X-CSRF-Token"], "server-token");
});

test("name search offers separate Unicode identities and fetches the selected exact TMDb ID", async () => {
  const harness = searchHarness([{ choices: [{ tmdb_id: 777, name: "Renée", profile_image_url: "https://image.tmdb.org/t/p/w185/renee.jpg", known_for_department: "Acting", known_for: ["Film"] }, { tmdb_id: 778, name: "Renée" }] }, { people: [searchPerson()] }]);
  await harness.search("Renée");
  const choices = harness.ids["poster-search-choices"].children;
  assert.equal(choices.length, 2);
  assert.equal(choices[0].attributes["aria-label"], "Select Renée, TMDb 777");
  assert.equal(descendants(choices[0], (node) => node.tag === "img")[0].src, "https://image.tmdb.org/t/p/w185/renee.jpg");
  assert.equal(descendants(choices[0], (node) => node.textContent === "Known For: Acting (Film)").length, 1);
  assert.equal(descendants(choices[1], (node) => node.textContent === "TMDb ID: 778").length, 1);
  assert.equal(descendants(choices[1], (node) => node.textContent === "No profile image")[0].hidden, false);
  choices[1].events.click();
  await new Promise(setImmediate);
  assert.equal(harness.calls[1][0], "/api/people/search?q=778");
});

test("failed search thumbnails retain identity and show a missing-photo placeholder", async () => {
  const harness = searchHarness([{ choices: [{ tmdb_id: 777, name: "Mel Gibson", profile_image_url: "https://image.tmdb.org/t/p/w185/mel.jpg" }] }]);
  await harness.search("Mel Gibson");
  const choice = harness.ids["poster-search-choices"].children[0];
  const image = descendants(choice, (node) => node.tag === "img")[0];
  const placeholder = descendants(choice, (node) => node.textContent === "No profile image")[0];
  assert.equal(placeholder.hidden, true);
  image.events.error();
  assert.equal(image.hidden, true);
  assert.equal(placeholder.hidden, false);
  assert.equal(choice.attributes["aria-label"], "Select Mel Gibson, TMDb 777");
});

test("selected search and main-list cards share identical metadata, image layout and collapsed sections", async () => {
  const person = searchPerson("complete");
  const harness = searchHarness([{ people: [person] }]);
  await harness.search("777");
  const searchCard = harness.ids["poster-search-result"].children[0];
  const listCard = harness.sandbox.addPerson(person, harness.sandbox.document.createElement("div"));
  const serialize = (card) => JSON.stringify(card, (key, value) => ["events", "classList"].includes(key) ? undefined : value);
  assert.equal(serialize(searchCard), serialize(listCard));
  for (const card of [searchCard, listCard]) {
    assert.equal(card.children.find((child) => child.className === "image-row").children.length, 1);
    assert.equal(descendants(card, (node) => node.textContent === "Show source images").length, 1);
    assert.equal(descendants(card, (node) => node.textContent === "A known film").length, 1);
    assert.equal(descendants(card, (node) => node.className === "people-image-search").length, 1);
    assert(descendants(card, (node) => node.tag === "details").every((node) => !node.open));
  }
});

test("complete and unavailable inventories have no request button and show exactly two source tiles", async () => {
  for (const state of ["complete", "pending_verification"]) {
    const harness = searchHarness([{ people: [searchPerson(state)] }]);
    await harness.search("777");
    const card = harness.ids["poster-search-result"].children[0];
    assert.equal(descendants(card, (node) => node.textContent === "Request poster").length, 0);
    const grid = descendants(card, (node) => node.className === "poster-style-gallery")[0];
    assert.equal(grid.children.length, 2);
    if (state === "pending_verification") {
      assert.equal(descendants(grid, (node) => node.textContent === "Unknown").length, 2);
      assert.equal(descendants(grid, (node) => node.textContent === "Missing").length, 0);
    } else assert.equal(descendants(grid, (node) => node.tag === "img").length, 2);
  }
});

test("historical README metadata stays out of the two canonical source tiles", async () => {
  const person = searchPerson();
  person.style_availability.bw = { label: "BW", status: "missing", verification_source: "readme_index", reason: "Not listed in the repository's generated README index." };
  person.style_availability.transparent = { label: "Transparent", status: "unknown", reason: "Index unavailable." };
  const harness = searchHarness([{ people: [person] }]);
  await harness.search("777");
  const grid = descendants(harness.ids["poster-search-result"], (node) => node.className === "poster-style-gallery")[0];
  assert.equal(descendants(grid, (node) => node.textContent === "Not listed").length, 0);
  assert.equal(grid.children[1].title, person.style_availability.transparent.reason);
  assert.equal(descendants(grid, (node) => node.textContent === "Unknown").length, 1);
  assert.equal(descendants(grid, (node) => node.textContent === "Missing").length, 0);
});

for (const original of ["present", "missing", "unknown"]) {
  for (const transparent of ["present", "missing", "unknown"]) {
    test(`exactly Original/Transparent tiles: ${original}/${transparent}`, () => {
      const person = searchPerson();
      person.style_availability.primary.status = original;
      person.style_availability.transparent.status = transparent;
      const before = JSON.stringify(person);
      const grid = searchHarness([]).sandbox.window.PeopleImages.styleGallery(person);
      assert.equal(grid.children.length, 2);
      assert.equal(descendants(grid, (node) => node.tag === "img").length, [original, transparent].filter((status) => status === "present").length);
      assert.equal(descendants(grid, (node) => node.textContent === "Original — JPEG, 1000×1500").length, 1);
      assert.equal(descendants(grid, (node) => node.textContent === "Transparent — PNG, 1000×1500").length, 1);
      assert.equal(JSON.stringify(person), before);
    });
  }
}

test("duplicate requests retain each submission and failed requests can be retried with a visible error", async () => {
  const duplicate = searchHarness([{ people: [searchPerson("incomplete", true)] }]);
  await duplicate.search("777");
  assert.equal(descendants(duplicate.ids["poster-search-result"], (node) => node.textContent === "Add my request")[0].disabled, false);
  const failing = searchHarness([{ people: [searchPerson()] }, { error: "TMDb unavailable" }]);
  await failing.search("777");
  const button = descendants(failing.ids["poster-search-result"], (node) => node.textContent === "Request poster")[0];
  await button.events.click();
  assert.equal(button.disabled, false);
  assert.equal(failing.ids["poster-search-status"].textContent, "TMDb unavailable");
});

test("people without TMDb artwork get portrait search and submission links instead of a request button", async () => {
  for (const posterStatus of ["incomplete", "pending_verification"]) {
    const person = { ...searchPerson(posterStatus), tmdb_id: 2026, tmdb_image: null, tmdb_image_status: "missing", can_add: false, metadata_tags: ["Missing TMDb"], tmdb_images_url: "https://www.themoviedb.org/person/2026/images/profiles" };
    const harness = searchHarness([{ people: [person] }]);
    await harness.search("2026");
    const card = harness.ids["poster-search-result"].children[0];
    assert.equal(descendants(card, (node) => node.textContent === "Request poster").length, 0);
    const guidance = descendants(card, (node) => node.className === "person-guidance")[0];
    assert(!guidance.hidden);
    assert.equal(guidance.children[0].textContent, "TMDb image required");
    const links = descendants(guidance, (node) => node.tag === "a");
    assert.equal(links[0].children[0], "Google Image Search");
    assert.equal(new URL(links[0].href).searchParams.get("q"), person.name);
    assert.equal(links[1].href, person.tmdb_images_url);
    assert(guidance.children[1].children.includes(", then submit it to "));
    assert(guidance.children[1].children.some((child) => typeof child === "string" && child.includes("Once a suitable image is available on TMDb")));
    assert.equal(harness.calls.length, 1);
  }
});

test("inconclusive TMDb artwork checks offer a retry explanation rather than a new request", async () => {
  const reason = "TMDb image verification is unavailable. Please try again later.";
  const person = { ...searchPerson(), tmdb_image: null, tmdb_image_status: "unknown", can_add: false, metadata_tags: ["TMDb verification pending"], request_unavailable_reason: reason };
  const harness = searchHarness([{ people: [person] }]);
  await harness.search("777");
  const card = harness.ids["poster-search-result"].children[0];
  assert.equal(descendants(card, (node) => node.textContent === "Request poster").length, 0);
  assert.equal(descendants(card, (node) => node.textContent === reason).length, 1);
  assert.equal(descendants(card, (node) => node.className === "person-guidance")[0].hidden, true);
});

test("existing requests stay visibly requested when TMDb artwork is missing", async () => {
  const person = { ...searchPerson("incomplete", true), tmdb_image: null, tmdb_image_status: "missing", can_add: false, metadata_tags: ["Missing TMDb"], tmdb_images_url: "https://www.themoviedb.org/person/777/images/profiles" };
  const harness = searchHarness([{ people: [person] }]);
  await harness.search("777");
  const card = harness.ids["poster-search-result"].children[0];
  assert.equal(descendants(card, (node) => node.textContent === "Already requested")[0].disabled, true);
  assert.equal(descendants(card, (node) => node.textContent === "Request poster").length, 0);
});

function loadingHarness(responses) {
  class Element {
    constructor() { this.children = []; this.dataset = {}; this.events = {}; this.replacements = 0; this.textContent = ""; }
    replaceChildren(...children) { this.children = children; this.replacements += 1; }
    addEventListener(name, callback) { this.events[name] = callback; }
    querySelector() { return null; }
  }
  const ids = Object.fromEntries(["gallery", "pagination", "loadingPanel", "loadingTitle", "loadingDetail", "loadingElapsed", "loadingRetry", "tagCount", "githubWarning", "githubAdmin"].map((id) => [id, new Element()]));
  function makeCard(person) {
    const card = { person, expanded: false, classList: { toggle() {}, contains() { return false; } } };
    const controls = { hidden: false };
    let ownership = makeOwnership(person);
    function makeOwnership(value) {
      return { person: value, hidden: !value.ownership_visible, style: {}, getBoundingClientRect: () => ({ height: 40 }),
        replaceWith(next) { ownership = next; card.person = next.person; ownership.replaceWith = this.replaceWith; } };
    }
    card.querySelector = (selector) => selector === ".person-controls" ? controls : selector === ".people-ownership" ? ownership : null;
    return card;
  }
  const timers = new Map();
  const calls = [];
  const windowEvents = {};
  let timerId = 0;
  const clock = { now: Date.now() };
  class TestDate extends Date { static now() { return clock.now; } }
  const sandbox = vm.createContext({
    ...ids, apiParams: new URLSearchParams("background=1&per_page=10"),
    updatePeopleAuthorization: () => {},
    tagQuery: "", renderedPeople: "", actionsEnabled: false, stopped: false, loadingStarted: clock.now, loadingTimer: null,
    renderDynamicTagFilters: () => {},
    addPerson: (person) => ids.gallery.children.push(makeCard(person)),
    ownershipControls: (person) => ({ person, hidden: !person.ownership_visible, style: {}, getBoundingClientRect: () => ({ height: 40 }) }),
    pageLink: () => ({}), pageJumper: () => ({}),
    URLSearchParams, AbortController, Date: TestDate,
    setTimeout: (callback, delay) => { timerId += 1; timers.set(timerId, { callback, delay }); return timerId; },
    clearTimeout: (id) => timers.delete(id),
    window: { addEventListener: (name, callback) => { windowEvents[name] = callback; } },
    fetch: async (url, options) => {
      calls.push({ url, options });
      const next = responses.shift();
      if (typeof next === "function") return next(options);
      if (next instanceof Error) throw next;
      return { ok: !next.error, json: async () => next };
    },
  });
  vm.runInContext(source.slice(source.indexOf("function renderPeoplePage(")), sandbox);
  return {
    ids, calls, sandbox, timers, clock, windowEvents,
    async settle() { await new Promise(setImmediate); },
    async tick(delay) {
      const [id, timer] = [...timers].find(([, item]) => item.delay === delay);
      timers.delete(id);
      await timer.callback();
      await new Promise(setImmediate);
    },
  };
}

function loadingResponse(overrides = {}) {
  return {
    people: [{ name: "Gabee" }], page: 1, total: 1, total_pages: 1,
    actions_enabled: false, available_tags: [],
    loading: { refreshing: true, phase: "repositories", message: "Checking Kometa poster repositories.", completed: 2, total: 7 },
    ...overrides,
  };
}

for (const transparent of ["present", "unknown"]) {
  test(`completion guidance depends on canonical checks only: transparent ${transparent}`, async () => {
    const harness = loadingHarness([loadingResponse({
      people: [{ name: "Person", style_availability: {
        primary: { status: "present" }, transparent: { status: transparent },
        bw: { status: "unknown" }, signature: { status: "missing" },
      } }],
      loading: { refreshing: false, phase: "complete" },
    })]);
    await harness.settle();
    assert.doesNotMatch(harness.ids.loadingDetail.textContent, /all seven/);
    if (transparent === "unknown") assert.match(harness.ids.loadingDetail.textContent, /required source checks are unavailable/);
    else assert.match(harness.ids.loadingDetail.textContent, /Original and Transparent/);
  });
}

test("People loading shows saved cards and real progress without rebuilding their images on each poll", async () => {
  const harness = loadingHarness([
    loadingResponse(),
    loadingResponse({ loading: { refreshing: true, phase: "profiles", message: "Loading TMDb profile details.", completed: 3, total: 10 } }),
    loadingResponse({ loading: { refreshing: false, phase: "complete", message: "People and poster checks updated." } }),
  ]);
  await harness.settle();
  assert.equal(harness.ids.gallery.children[0].person.name, "Gabee");
  assert.match(harness.ids.loadingTitle.textContent, /2 of 7/);
  assert.match(harness.ids.loadingDetail.textContent, /Showing saved people/);
  const card = harness.ids.gallery.children[0];
  card.expanded = true;
  await harness.tick(1500);
  assert.match(harness.ids.loadingTitle.textContent, /3 of 10/);
  assert.equal(harness.ids.gallery.children[0], card);
  assert.equal(harness.ids.gallery.replacements, 1);
  await harness.tick(1500);
  assert.equal(harness.ids.loadingPanel.dataset.busy, "false");
  assert.equal(harness.ids.loadingRetry.hidden, false);
  assert.equal(harness.timers.size, 0);
  assert.equal(card.expanded, true);
});

test("repository polling distinguishes transient verification from a change in ownership", async () => {
  const person = { tmdb_id: 4705772, name: "Sara Boustany", ownership_visible: true, can_claim: true, owner: null, is_owner: false };
  const publicPerson = { tmdb_id: person.tmdb_id, name: person.name };
  const harness = loadingHarness([
    loadingResponse({ people: [person], authorization: { state: "verified" } }),
    loadingResponse({ people: [publicPerson], authorization: { state: "service_unavailable" } }),
    loadingResponse({ people: [{ ...person, can_claim: false, owner: { name: "Other Contributor" } }], authorization: { state: "verified" }, loading: { refreshing: false } }),
  ]);
  await harness.settle();
  assert.equal(harness.ids.gallery.children[0].person.can_claim, true);
  await harness.tick(1500);
  const paused = harness.ids.gallery.children[0].person;
  assert.equal(paused.owner, undefined);
  assert.equal(paused.ownership_visible, undefined);
  assert.equal(paused.can_claim, undefined);
  const rendering = searchHarness([]).sandbox;
  const ownership = rendering.ownershipControls(paused);
  assert.equal(ownership.hidden, true);
  assert.equal(descendants(ownership, (node) => node.tag === "button").length, 0);
  await harness.tick(1500);
  const recovered = harness.ids.gallery.children[0].person;
  assert.equal(recovered.owner.name, "Other Contributor");
  assert.equal(recovered.ownership_stale, undefined);
});

for (const state of ["anonymous", "reauthorization_required", "membership_denied"]) {
  test(`polling clears last verified ownership on ${state} and cannot resurrect it after a later outage`, async () => {
    const publicPerson = { tmdb_id: 4705772, name: "Sara Boustany" };
    const harness = loadingHarness([
      loadingResponse({ people: [{ ...publicPerson, ownership_visible: true, owner: { name: "Existing owner" } }], authorization: { state: "verified" } }),
      loadingResponse({ people: [publicPerson], authorization: { state } }),
      loadingResponse({ people: [publicPerson], authorization: { state: "service_unavailable" }, loading: { refreshing: false } }),
    ]);
    await harness.settle();
    await harness.tick(1500);
    assert.equal(harness.ids.gallery.children[0].person.owner, undefined);
    await harness.tick(1500);
    assert.equal(harness.ids.gallery.children[0].person.owner, undefined);
    assert.equal(harness.ids.gallery.children[0].person.can_claim, undefined);
  });
}

test("unverified responses cannot disclose a stale owner or unclaimed badge", async () => {
  const h = loadingHarness([loadingResponse({ people: [{ tmdb_id: 703, ownership_visible: true, owner: { name: "Private owner" }, can_claim: true }], authorization: { state: "service_unavailable" }, loading: { refreshing: false } })]);
  await h.settle();
  assert.equal(h.ids.gallery.children[0].person.owner, undefined);
  assert.equal(h.ids.gallery.children[0].person.can_claim, undefined);
});

test("People loading explains GitHub cooldown instead of showing an endless spinner", async () => {
  const harness = loadingHarness([loadingResponse({ loading: { refreshing: true, message: "Checking poster availability.", retry_at: Date.now() / 1000 + 3600 } })]);
  await harness.settle();
  assert.match(harness.ids.loadingDetail.textContent, /GitHub has temporarily paused poster verification/);
  assert.match(harness.ids.loadingDetail.textContent, /resume after/);
  assert.equal(harness.ids.gallery.children.length, 1);
});

test("People loading explains confirmed token expiration and rejected credentials separately", async () => {
  for (const [state, message] of [["expired", /token has expired/], ["rejected", /expired, been revoked, or be invalid/], ["missing", /No GitHub token is configured/]]) {
    const harness = loadingHarness([loadingResponse({ loading: { refreshing: false, phase: "complete", github_authentication: { state } } })]);
    await harness.settle();
    assert.equal(harness.ids.githubWarning.hidden, false);
    assert.match(harness.ids.githubWarning.textContent, message);
    assert.equal(harness.ids.githubAdmin.hidden, false);
    assert.equal(harness.ids.gallery.children.length, 1);
  }
});

test("People loading warns ahead of known token expiration without inventing an expiration date", async () => {
  const expiring = loadingHarness([loadingResponse({ loading: { refreshing: false, github_authentication: { state: "valid", expires_at: Date.now() / 1000 + 86400 } } })]);
  await expiring.settle();
  assert.match(expiring.ids.githubWarning.textContent, /token expires on/);
  assert.equal(expiring.ids.githubWarning.hidden, false);
  const unknown = loadingHarness([loadingResponse({ loading: { refreshing: false, github_authentication: { state: "valid", expires_at: null } } })]);
  await unknown.settle();
  assert.equal(unknown.ids.githubWarning.hidden, true);
});

test("People loading preserves saved cards when a later progress request fails and offers retry", async () => {
  const harness = loadingHarness([loadingResponse(), new Error("Network unavailable"), loadingResponse({ loading: { refreshing: false, phase: "complete" } })]);
  await harness.settle();
  await harness.tick(1500);
  assert.equal(harness.ids.gallery.children.length, 1);
  assert.match(harness.ids.loadingDetail.textContent, /Network unavailable/);
  assert.equal(harness.ids.loadingRetry.hidden, false);
  assert.equal(harness.ids.loadingPanel.dataset.busy, "false");
  await harness.ids.loadingRetry.events.click();
  assert.equal(new URL(harness.calls[2].url, "https://example.test").searchParams.get("retry"), "1");
});

test("People loading times out an unresponsive request with an explanation and retry", async () => {
  const harness = loadingHarness([({ signal }) => new Promise((resolve, reject) => signal.addEventListener("abort", () => {
    const error = new Error("Aborted"); error.name = "AbortError"; reject(error);
  }))]);
  await harness.tick(15000);
  assert.match(harness.ids.loadingTitle.textContent, /taking too long/);
  assert.match(harness.ids.loadingDetail.textContent, /timed out/);
  assert.equal(harness.ids.loadingRetry.hidden, false);
  assert.equal(harness.ids.loadingPanel.dataset.busy, "false");
});

test("People loading does not claim there are no matches while the list is still being prepared", async () => {
  const harness = loadingHarness([loadingResponse({ people: [] })]);
  await harness.settle();
  assert.equal(harness.ids.gallery.textContent, "The People list is still being prepared.");
});

test("People loading bounds automatic polling and stops when the visitor leaves", async () => {
  const harness = loadingHarness([loadingResponse(), loadingResponse()]);
  await harness.settle();
  harness.clock.now += 180000;
  await harness.tick(1500);
  assert.equal(harness.timers.size, 0);
  assert.match(harness.ids.loadingDetail.textContent, /taking longer than expected/);
  assert.equal(harness.ids.loadingRetry.hidden, false);
  assert.equal(harness.ids.gallery.children.length, 1);

  const leaving = loadingHarness([loadingResponse()]);
  await leaving.settle();
  leaving.windowEvents.pagehide();
  assert.equal(leaving.timers.size, 0);
});

test("claimed cards show the actual processing step and open individual review", () => {
  const h = searchHarness([]);
  const opened = [];
  h.sandbox.window.PeopleProcessing = { individual: (person) => opened.push(person) };
  for (const [status, label] of [[undefined, "Prepare artwork"], ["queued", "Queued for processing"], ["leased", "Processing artwork"], ["processed", "Review processed artwork"], ["requires_review", "Review required"], ["dead", "Processing failed"], ["cancelled", "Processing cancelled"], ["publication_needs_attention", "Review GitHub publication"]]) {
    const person = { tmdb_id: 777, ownership_visible: true, is_owner: true, processing_status: status };
    const area = h.sandbox.ownershipControls(person);
    const prepare = area.children.find((child) => child.textContent === label);
    assert.ok(prepare);
    prepare.events.click();
    assert.equal(opened.at(-1), person);
  }
});

test("ownership refresh keeps cards and expanded images in place while removing private controls", async () => {
  const owner = { tmdb_id: 703, name: "Person", owner: { name: "Owner" }, ownership_visible: true, is_owner: true };
  const h = loadingHarness([loadingResponse({ people: [owner], authorization: { state: "verified" }, actions_enabled: true, loading: { refreshing: false } })]);
  await h.settle();
  const card = h.ids.gallery.children[0];
  card.expanded = true;
  h.sandbox.renderPeoplePage(loadingResponse({ people: [owner], authorization: { state: "verifying" }, loading: { refreshing: false } }));
  assert.equal(h.ids.gallery.children[0], card);
  assert.equal(h.ids.gallery.replacements, 1);
  assert.equal(card.expanded, true);
  assert.equal(card.person.owner, undefined);
  const placeholder = card.querySelector(".people-ownership");
  assert.equal(placeholder.style.visibility, "hidden");
  assert.equal(placeholder.style.minHeight, "40px");
  h.sandbox.renderPeoplePage(loadingResponse({ people: [owner], authorization: { state: "verified" }, actions_enabled: true, loading: { refreshing: false } }));
  assert.equal(h.ids.gallery.children[0], card);
  assert.equal(card.person.owner.name, "Owner");
  assert.equal(card.expanded, true);
});
