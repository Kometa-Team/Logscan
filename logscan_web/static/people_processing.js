/* Human queue coordination. Processing never approves or publishes artwork. */
(() => {
  const limit = 100;
  function chunks(values, size = 20) {
    const result = [];
    for (let index = 0; index < values.length; index += size) result.push(values.slice(index, index + size));
    return result;
  }
  function selection(currentLimit = () => limit) {
    const values = new Set();
    return {
      add(ids) {
        const combined = new Set([...values, ...ids]);
        if (combined.size > currentLimit()) throw new Error(`Select at most ${currentLimit()} requests. Narrow the filter first.`);
        combined.forEach((id) => values.add(id));
      },
      toggle(id, checked) { if (checked) this.add([id]); else values.delete(id); },
      clear() { values.clear(); },
      has(id) { return values.has(id); },
      ids() { return [...values]; },
    };
  }
  window.PeopleProcessingModel = { chunks, selection };
  const element = (id) => document.querySelector(`#processing-${id}`);
  const panel = element("console");
  if (!panel) return;
  let member = false;
  let maintainer = false;
  let individual = null;
  let opened = false;
  let page = 1;
  let totalPages = 1;
  let rows = [];
  let busy = false;
  let generation = 0;
  let authorizationEpoch = 0;
  let membershipState = "anonymous";
  const membershipWaiters = new Set();
  let batchView = "active";
  let batchPage = 1;
  let batchPages = 1;
  let batchRequest = 0;
  let appliedStatus = "all";
  let appliedClaim = "all";
  const selected = selection(() => maintainer && appliedStatus === "Approved / Ready to publish" ? 2000 : limit);
  let pendingOwnership = null;
  const stages = new Map();
  const sourceModes = new Map();
  const selectedPaths = new Map();
  const replacements = new Set();
  const galleries = new Map();
  const openGalleries = new Set();
  const openWorkflows = new Set();
  const openRequests = new Set();
  const checkboxes = new Map();
  const networkQueue = [];
  let activePhotoRequests = 0;
  const MAX_PHOTO_REQUESTS = 4;
  let reviews = [];
  let qaReviews = [];
  const reviewedResults = new Map();
  const markedResults = new Set();
  let countsTimer = null;
  let activeCountQuery = "";
  let manualRefreshPending = false;
  const awaitingReview = "Awaiting review";
  const maintainerReviewLabel = "Awaiting Maintainer Review";
  const publicationAttention = "Publication needs attention";
  const ownershipActions = ["claim-selected", "unclaim-selected"];
  const publicationActions = ["publish-selected", "publish-all", "publication-batches"];
  const bulkActions = [...ownershipActions, "review", "review-results", ...publicationActions];
  const workflowActions = {
    all: bulkActions,
    "Not queued": [...ownershipActions, "review"],
    "Ready to process": ["review"],
    Queued: [],
    Processing: [],
    Completed: ["review-results"],
    "Requires review": ["review"],
    "Requires QA intervention": ["review"],
    "Awaiting review": ["review-results"],
    "Approved / Ready to publish": publicationActions,
    Publishing: ["publication-batches"],
    "PRs awaiting merge": ["publication-batches"],
    "Partially merged": ["publication-batches"],
    Published: ["publication-batches"],
    [publicationAttention]: ["publication-batches"],
    Failed: ["review"],
    Cancelled: ["review"],
    "Failed / Needs attention": ["review"],
    "Action required": [],
  };
  const workflowGuidance = {
    "Not queued": "Claim work or open a request to check its artwork and choose a source.",
    "Ready to process": "Select the requests you want to process. Choose a different TMDb photo if needed, then tap Review selected requests. The review checks both artwork repositories and shows which requests can be submitted.",
    Queued: "Open a request for dispatch details or to cancel it.",
    Processing: "Open a request to check progress or cancel its active job.",
    Completed: "Select artwork still awaiting approval, or open a request for its result and publication status.",
    "Requires review": "Choose a photograph for each request, then review selected QA choices and proceed together.",
    "Requires QA intervention": "Choose a photograph for each request, then Review selected QA choices. Head-chop exceptions apply to evaluated photos that passed colour and transparency. Other quality failures require a different verified photo.",
    "Awaiting review": "Select people, then choose Review selected artwork to jump to their results below.",
    "Approved / Ready to publish": "Select approved artwork to plan publication, or choose Publish all eligible.",
    Publishing: "Open a request or show publication batches to check publisher progress.",
    "PRs awaiting merge": "Open a request or show publication batches to find the GitHub pull requests.",
    "Partially merged": "Open a request or show publication batches to find the remaining pull requests.",
    Published: "Open a request or show publication batches to see what was published.",
    [publicationAttention]: "Open a request to see the affected repository target and available retry.",
    Failed: "Open a request to inspect the failure, retry when available or review a new source.",
    Cancelled: "Open a request to resume an eligible job or review a new source.",
    "Failed / Needs attention": "Open a request to see why it needs attention and which actions are available.",
    "Action required": "Open each request to see the next action for its current status.",
  };
  const statusViews = [["ready", "Ready to process"], ["queued", "Queued"], ["processing", "Processing"], ["completed", "Completed"], ["requires-review", "Requires review"], ["failed", "Failed"], ["cancelled", "Cancelled"], ["action-required", "Action required"], ["qa-intervention", "Requires QA intervention"], ["awaiting-review", "Awaiting review"], ["approved", "Approved / Ready to publish"], ["publishing", "Publishing"], ["awaiting-merge", "PRs awaiting merge"], ["published", "Published"], ["needs-attention", "Failed / Needs attention"], ["publication-attention", publicationAttention], ["all", "all"]];
  const publicationLabels = { queued: "Queued for publisher", publishing: "Publishing", awaiting_merge: "PRs awaiting merge", partially_merged: "Partially merged", published: "Published to both repositories", needs_attention: "Needs attention" };
  const batchLabels = { queued: "Queued", publishing: "Publishing", watching: "Awaiting merge", closed: "PR closed", done: "Verified", split: "Replanned", attention: "Needs attention" };
  const targetLabels = { pending: "Pending", pr_open: "PR awaiting merge", pr_closed: "PR closed", merged_verified: "Merge verified" };
  const publicationHelp = {
    publication_member_unavailable: "Check the paired repository target and the saved approval before retrying.",
    approval_integrity_failed: "Ask a Maintainer to verify the saved approval and restore any missing or invalid approved artifacts.",
    artifact_integrity_failed: "Ask a Maintainer to verify the saved approved artifacts before retrying.",
    github_unavailable: "Check GitHub availability before retrying.",
    pull_request_closed: "Confirm why the PR closed before retrying the affected target.",
    sealed_batch_preflight_failed: "Ask a Maintainer to check the sealed batch and its repository targets before retrying.",
    published_file_conflict: "Check the current GitHub artwork against the approved output before retrying.",
    published_file_missing: "Check the merged PR and current GitHub artwork before retrying.",
  };

  function node(tag, text, className) {
    const item = document.createElement(tag);
    if (text !== undefined) item.textContent = text;
    if (className) item.className = className;
    return item;
  }
  function button(text, action) {
    const item = node("button", text, "secondary-button");
    item.type = "button";
    item.addEventListener("click", () => run(action, `${text}…`));
    return item;
  }
  function outputUrl(job, kind) { return `/api/people/jobs/${job.id}/outputs/${kind}`; }
  function outputLabel(kind) { return kind === "original" ? "Original JPEG" : "Transparent PNG"; }
  function candidateReason(reason) {
    return {
      head_chop: "The head or subject appears to touch the top edge after background removal; it may be cut off.",
      noncolor: "The required colour check failed.",
      invalid_alpha: "The required transparency check failed.",
      qa_unavailable: "A required quality check could not be completed.",
      invalid_image: "The photograph could not be processed as a valid image.",
      face_crop: "The worker reported a face or crop issue.",
      qa_passed: "The required quality checks passed.",
      head_chop_override: "A Maintainer accepted the head-chop warning for this exact photograph. Colour and transparency passed.",
    }[reason] || reason.replaceAll("_", " ");
  }
  function openImage(job, kind) {
    const viewer = element("image-viewer");
    const image = element("image-full");
    const label = outputLabel(kind);
    element("image-title").textContent = label;
    element("image-background").className = `processing-image-background${kind === "transparent" ? " processing-checkerboard" : ""}`;
    element("image-error").hidden = true;
    image.hidden = false; image.alt = label; image.src = outputUrl(job, kind);
    viewer.showModal();
    element("image-close").focus();
  }
  element("image-close").addEventListener("click", () => element("image-viewer").close());
  element("image-viewer").addEventListener("cancel", (event) => { event.preventDefault(); element("image-viewer").close(); });
  element("image-full").addEventListener("error", () => {
    element("image-full").hidden = true;
    element("image-error").hidden = false;
  });
  function outputPreview(job, kind, output) {
    const label = outputLabel(kind);
    const figure = node("figure", undefined, "processing-output");
    const dimensions = Array.isArray(output?.dimensions) ? ` · ${output.dimensions.join(" × ")} px` : "";
    const bytes = Number.isFinite(output?.bytes) ? ` · ${output.bytes.toLocaleString()} bytes` : "";
    figure.append(node("figcaption", `${label}${dimensions}${bytes}`));
    if (!output) { figure.append(node("p", "No output image.")); return figure; }
    const preview = node("button", undefined, `processing-output-button${kind === "transparent" ? " processing-checkerboard" : ""}`);
    preview.type = "button"; preview.setAttribute("aria-label", `Enlarge ${label}`); preview.setAttribute("aria-haspopup", "dialog");
    const image = node("img"); image.alt = label; image.loading = "lazy";
    const error = node("p", "Image unavailable. Retry preview.", "processing-image-error"); error.hidden = true;
    const retry = node("button", "Retry preview", "secondary-button"); retry.type = "button"; retry.hidden = true;
    const loadPreview = () => { error.hidden = true; retry.hidden = true; preview.hidden = false; image.removeAttribute("src"); image.src = outputUrl(job, kind); };
    image.addEventListener("error", () => { preview.hidden = true; error.hidden = false; retry.hidden = false; });
    preview.addEventListener("click", () => openImage(job, kind));
    retry.addEventListener("click", loadPreview);
    preview.append(image); figure.append(preview, error, retry); loadPreview();
    return figure;
  }
  function count() { element("count").textContent = `${selected.ids().length} selected`; }
  function showCounts(counts) {
    for (const [id, status] of statusViews) element(`count-${id}`).textContent = String(counts?.[status] ?? "—");
    element("count-unclaimed").textContent = String(counts?.Unclaimed ?? "\u2014");
  }
  async function refreshCounts() {
    if (!opened || !member || !activeCountQuery || individual) return;
    const current = generation;
    const query = new URLSearchParams(activeCountQuery);
    if (maintainer) query.set("counts_only", "1");
    const data = await api(`${inventoryPath()}?${query}`);
    if (!opened || !member || current !== generation) return;
    if (maintainer) showCounts(data.counts);
  }
  function scheduleCounts() {
    clearTimeout(countsTimer);
    if (!opened || !member || !maintainer || individual) return;
    countsTimer = setTimeout(async () => {
      try {
        if (!busy && !document.hidden) {
          await refreshCounts();
          if (!busy && batchView === "active" && !element("batch-progress").hidden) await showPublicationBatches();
        }
      } catch { /* Keep the last counts; explicit refresh reports errors. */ }
      finally { scheduleCounts(); }
    }, 30000);
    countsTimer?.unref?.();
  }
  function clearResultReview() {
    reviewedResults.clear();
    markedResults.clear();
    element("results-panel").hidden = true;
    element("results-rows").replaceChildren();
    element("approval-message").textContent = "";
  }
  function invalidate({ keepResultReview = false } = {}) {
    reviews = [];
    qaReviews = [];
    element("review-panel").hidden = true;
    if (!keepResultReview) clearResultReview();
    if (element("results-panel").hidden) element("request-list").open = true;
  }
  function inQAReview() {
    return maintainer && !individual && ["Requires QA intervention", "Requires review"].includes(appliedStatus);
  }
  function inMaintainerReview() {
    return maintainer && !individual && appliedStatus === awaitingReview;
  }
  function availableActions() {
    if (individual) return ["review"];
    if (appliedClaim === "unclaimed" && appliedStatus === "all") return ["claim-selected"];
    const actions = maintainer ? workflowActions[appliedStatus] || [] : ownershipActions;
    return actions.filter((id) => {
      if (appliedClaim === "unclaimed") return !["unclaim-selected", "review"].includes(id);
      return appliedClaim !== "claimed" || id !== "claim-selected";
    });
  }
  function isSelectable(person) {
    if (appliedStatus !== "Completed") return true;
    const job = person.job;
    return Boolean(job && !job.approved && !job.rejected && !job.publication_status && !job.approval_integrity_failed);
  }
  function focusSection(target) {
    target.focus({ preventScroll: true });
    target.scrollIntoView({ block: "start" });
  }
  function filters() {
    return new URLSearchParams({ q: element("query").value, claim: element("claim").value, ...(maintainer ? { status: element("status").value, source: element("source").value } : {}) });
  }
  function inventoryPath() { return maintainer ? "/api/people/processing" : "/api/people/ownership/inventory"; }
  function sync() {
    const actions = availableActions();
    const unavailable = busy || !member;
    const hasSelection = selected.ids().length > 0;
    const selectionOptions = actions.some((id) => !["publish-all", "publication-batches"].includes(id));
    element("open").hidden = !member && !opened;
    element("open").disabled = !member;
    element("open").textContent = maintainer ? "Processing Console" : "Manage claims";
    element("open").setAttribute("aria-expanded", String(opened));
    element("help-public").hidden = member;
    element("help-contributor").hidden = !member || maintainer;
    element("help-maintainer").hidden = !member || !maintainer;
    element("title").textContent = individual ? "Poster processing" : element("open").textContent;
    if (individual) {
      element("instructions").textContent = "Choose a TMDb photo if needed, then tap Review selected requests to verify the artwork and submit for processing.";
    } else if (maintainer) {
      element("instructions").textContent = appliedClaim === "unclaimed" && appliedStatus === "all"
        ? "Select the requests you want to claim."
        : workflowGuidance[appliedStatus] || `Use ${maintainerReviewLabel} to check generated artwork and Approved / Ready to publish to plan publication.`;
    } else {
      element("instructions").textContent = "Filter and select requests, then use Claim selected or Unclaim selected to update your claims.";
    }
    panel.hidden = !opened;
    element("filters").hidden = Boolean(individual);
    element("views").hidden = Boolean(individual) || !maintainer;
    element("status-label").hidden = !maintainer;
    element("source-label").hidden = !maintainer;
    element("options").hidden = !actions.includes("review");
    element("review").hidden = !maintainer && !individual;
    element("review").textContent = inQAReview() ? "Review selected QA choices" : "Review selected requests";
    element("review-title").textContent = inQAReview() ? "Review selected QA choices" : "Review before submitting";
    for (const id of [...publicationActions, "review-results"]) element(id).hidden = !maintainer || Boolean(individual);
    element("review-results").setAttribute("aria-expanded", String(!element("results-panel").hidden));
    for (const id of bulkActions) {
      const needsSelection = !["publish-all", "publication-batches"].includes(id);
      const overLimit = id !== "publish-selected" && selected.ids().length > limit;
      if ((inQAReview() || (maintainer && !individual && appliedStatus === "Ready to process")) && id !== "review") element(id).hidden = true;
      else if (ownershipActions.includes(id)) element(id).hidden = false;
      element(id).disabled = unavailable || !actions.includes(id) || (needsSelection && (!hasSelection || overLimit));
    }
    element("clear").disabled = unavailable || !hasSelection;
    element("select-page").disabled = unavailable || !selectionOptions || !rows.some(isSelectable);
    element("select-all").disabled = unavailable || !selectionOptions || !rows.length;
    for (const person of rows) {
      const checkbox = checkboxes.get(person.tmdb_id);
      if (checkbox) checkbox.disabled = unavailable || !selectionOptions || !isSelectable(person);
    }
    if (!member || !opened || !actions.includes("publication-batches")) element("batch-progress").hidden = true;
    element("publication-batches").setAttribute("aria-expanded", String(!element("batch-progress").hidden));
    element("publication-batches").textContent = element("batch-progress").hidden ? "Show publication batches" : "Hide publication batches";
    element("batch-prev").disabled = unavailable || batchPage <= 1;
    element("batch-next").disabled = unavailable || batchPage >= batchPages;
    element("batch-active").disabled = unavailable;
    element("batch-history").disabled = unavailable;
    element("approve-reviewed").hidden = !maintainer;
    element("approve-reviewed").disabled = busy || !member || !markedResults.size;
    element("controls").disabled = busy || !member;
    element("selection").hidden = Boolean(individual);
    element("prev").disabled = busy || !member || Boolean(individual) || page <= 1;
    element("next").disabled = busy || !member || Boolean(individual) || page >= totalPages;
    element("refresh").disabled = unavailable || manualRefreshPending;
    const pendingSelection = selected.ids().some((id) => galleries.get(id)?.staging);
    element("review").disabled ||= pendingSelection;
    const eligibleCount = qaReviews.length + reviews.flatMap((review) => review.people).filter((person) => person.eligible).length;
    const submitLabel = inQAReview() ? "Proceed with reviewed QA choices" : "Submit for processing";
    element("submit").disabled = busy || !member || pendingSelection || !eligibleCount;
    element("submit").textContent = eligibleCount ? `${submitLabel} (${eligibleCount})` : submitLabel;
    element("submit-end").disabled = element("submit").disabled;
    element("submit-end").textContent = element("submit").textContent;
    panel.setAttribute("aria-busy", String(busy));
  }
  async function api(path, options = {}) {
    if (!member) throw new Error("Verify your current Discord membership before processing work.");
    const timeout = new AbortController();
    const timer = setTimeout(() => timeout.abort(), 180000);
    try {
      const response = await fetch(path, { cache: "no-store", signal: timeout.signal, ...options });
      const data = await response.json();
      if (!response.ok) {
        if (data.authorization) window.PeopleOwnership?.failure(data.authorization);
        const error = new Error(data.error || "Processing request could not complete. Refresh verification and try again.");
        error.processingResponse = true;
        throw error;
      }
      return data;
    } finally { clearTimeout(timer); }
  }
  function post(path, value) {
    return api(path, { method: "POST", headers: { "Content-Type": "application/json", "X-CSRF-Token": document.querySelector("#poster-search").dataset.csrf }, body: JSON.stringify(value) });
  }
  async function run(action, description = "Working…") {
    if (busy) { element("message").textContent = "Another action is in progress. Please wait."; return; }
    busy = true; sync();
    element("message").dataset.loading = "true";
    element("message").textContent = description;
    try { await action(); }
    catch (error) { element("message").textContent = error.name === "AbortError" ? "The request timed out. A submission may have committed: retry the same review to recover its recorded results." : error.message; }
    finally { if (element("message").textContent === description) element("message").textContent = ""; element("message").dataset.loading = "false"; busy = false; sync(); }
  }
  // Bound downloads and staging without locking unrelated cards.
  function photoRequest(action) {
    return new Promise((resolve, reject) => {
      networkQueue.push({ action, resolve, reject });
      drainPhotoQueue();
    });
  }
  function drainPhotoQueue() {
    while (activePhotoRequests < MAX_PHOTO_REQUESTS && networkQueue.length) {
      const item = networkQueue.shift(); activePhotoRequests++;
      Promise.resolve().then(item.action).then(item.resolve, item.reject).finally(() => { activePhotoRequests--; drainPhotoQueue(); });
    }
  }
  function resumeMembershipWaiters() {
    for (const finish of membershipWaiters) finish();
  }
  function waitForMembershipRefresh() {
    return new Promise((resolve) => {
      const finish = () => {
        clearTimeout(timer);
        membershipWaiters.delete(finish);
        resolve();
      };
      const timer = setTimeout(finish, 36000);
      membershipWaiters.add(finish);
    });
  }
  async function waitForPhotoMembership(epoch) {
    if (epoch === authorizationEpoch && !member && membershipState === "verifying") await waitForMembershipRefresh();
    if (!member || epoch !== authorizationEpoch) throw new Error("Verification changed. Select or load the photograph again.");
  }
  function galleryFor(id) {
    if (!galleries.has(id)) galleries.set(id, { profiles: null, loading: false, loadPromise: null, staging: false, pending: null, next: null, serial: 0, message: "", error: "", update: null });
    return galleries.get(id);
  }
  function photoPicker(person) {
    const state = galleryFor(person.tmdb_id);
    const section = node("section", undefined, "processing-photo-picker");
    section.append(node("p", "Choose a colour portrait with space above the head when possible. The worker still checks image quality."));
    const grid = node("div", undefined, "processing-photo-grid");
    const reloadProgress = node("span", "", "processing-action-progress");
    reloadProgress.setAttribute("role", "status"); reloadProgress.setAttribute("aria-live", "polite");
    const notice = node("p", "", "processing-photo-notice");
    notice.setAttribute("role", "status"); notice.setAttribute("aria-live", "polite");
    const policyLabel = node("label", "If the selected photograph fails quality checks ");
    const policy = node("select");
    for (const [value, label] of [["strict_source", "Use only my selected photo"], ["automatic_recovery", "Allow another verified TMDb photo"]]) {
      const option = node("option", label); option.value = value; policy.append(option);
    }
    policy.addEventListener("change", () => { sourceModes.set(person.tmdb_id, policy.value); invalidate(); sync(); });
    policyLabel.append(policy);
    const reviewLink = node("a", "Go to request review");
    reviewLink.href = "#processing-review";
    reviewLink.addEventListener("click", (event) => {
      event.preventDefault();
      focusSection(element("review"));
    });
    const choices = [];
    function update() {
      reviewLink.hidden = !stages.has(person.tmdb_id) || state.staging;
      section.setAttribute("aria-busy", String(state.loading || state.staging));
      notice.dataset.loading = String(state.staging);
      notice.textContent = state.error || (state.pending ? `Selecting photo ${state.pending.index + 1}…` : state.loading ? "" : state.message || (stages.has(person.tmdb_id) ? "Selected photo ready for review." : inQAReview() ? "Choose a photograph to include in the QA review." : "No photo staged; the current TMDb profile is used by default."));
      reloadProgress.dataset.loading = String(state.loading);
      reloadProgress.textContent = state.loading ? "Loading TMDb photographs…" : !person.claimant ? "Claim this request to load TMDb photographs." : "";
      reloadPhotos.disabled = !person.claimant || state.loading;
      const exception = inQAReview() && Boolean(state.qaCandidate) && !state.stageFailed;
      policy.value = exception ? "strict_source" : sourceModes.get(person.tmdb_id) || "automatic_recovery";
      policy.disabled = exception || !sourceModes.has(person.tmdb_id) || state.staging;
      choices.forEach(([item, photo]) => {
        item.setAttribute("aria-pressed", String(selectedPaths.get(person.tmdb_id) === photo.path));
        item.dataset.pending = String(state.pending?.photo.path === photo.path);
      });
      if (state.qaUpdate) state.qaUpdate();
    }
    async function stageLoop() {
      while (state.next) {
        const target = state.next; state.next = null;
        try {
          const result = await photoRequest(async () => {
            if (!member || target.epoch !== authorizationEpoch) await waitForPhotoMembership(target.epoch);
            return target.photo.savedSha
              ? post(`/api/people/jobs/${person.job.id}/stage-evaluated-source`, { revision: person.job.result_revision, sha256: target.photo.savedSha })
              : post(`/api/people/tmdb-${person.tmdb_id}/processing/source`, { source: "tmdb", path: target.photo.path });
          });
          if (!member || target.epoch !== authorizationEpoch) await waitForPhotoMembership(target.epoch);
          if (target.serial === state.serial) {
            stages.set(person.tmdb_id, result.stage_id); state.confirmedSha = result.sha256; sourceModes.set(person.tmdb_id, "automatic_recovery"); selectedPaths.set(person.tmdb_id, target.photo.path);
            const job = person.job;
            state.qaCandidate = job?.status === "Requires review" && job.result_revision && job.head_chop_candidates?.includes(result.sha256)
              ? { tmdb_id: person.tmdb_id, name: person.name, claimant: person.claimant, job: job.id, revision: job.result_revision, stage_id: result.stage_id, sha256: result.sha256 }
              : null;
            const hint = result.colour_hint === "low_saturation" ? " This photo may be monochrome." : result.colour_hint === "colour_detected" ? " Colour detected in the source." : "";
            state.message = `${target.photo.savedSha ? "Saved evaluated photo" : `Photo ${target.index + 1}`} selected and ready for request review.${hint} The worker will check quality. Continue with ${inQAReview() ? "Review selected QA choices" : "Review selected requests"} when you are ready.`;
            state.error = "";
            state.stageFailed = false;
          }
        } catch (error) {
          if (target.serial === state.serial) {
            state.stageFailed = true;
            state.error = `${target.photo.savedSha ? "Saved evaluated photo" : `Photo ${target.index + 1}`} could not be selected: ${error.message || "Please retry."}`;
          }
        }
        if (state.update) state.update();
      }
      state.staging = false; state.pending = null; state.work = null;
      if (state.update) state.update(); sync();
    }
    function choose(photo, index) {
      if (!member || busy) { state.error = "Verify membership and wait for the current action before selecting a photo."; update(); return; }
      const target = { photo, index, serial: ++state.serial, epoch: authorizationEpoch };
      state.next = target; state.pending = target; state.error = ""; state.stageFailed = false; state.staging = true;
      if (inQAReview() && selected.ids().length < limit) {
        selected.add([person.tmdb_id]);
        const checkbox = checkboxes.get(person.tmdb_id);
        if (checkbox) checkbox.checked = true;
        count();
      }
      invalidate(); update(); sync();
      if (!state.work) state.work = stageLoop();
      return state.work;
    }
    function drawProfiles() {
      grid.replaceChildren(); choices.length = 0;
      for (const [index, saved] of (person.job?.evaluated_sources || []).entries()) {
        const photo = { path: `saved:${saved.sha256}`, savedSha: saved.sha256 };
        const choice = node("button", `Select saved evaluated photo ${index + 1}`, "secondary-button"); choice.type = "button";
        choice.disabled = !saved.path;
        choice.addEventListener("click", () => choose(photo, index));
        const image = node("img"); image.src = `/api/people/jobs/${person.job.id}/sources/${saved.sha256}`; image.alt = `Saved evaluated photo ${index + 1} of ${person.name}`; image.loading = "lazy";
        choice.append(node("span", !saved.path ? "Cannot select: verified TMDb provenance is unavailable." : saved.exception_eligible ? "Previously evaluated · head-chop exception may be available" : "Previously evaluated · not eligible for head-chop exception", "processing-photo-size"));
        choices.push([choice, photo]); choice.prepend(image); grid.append(choice);
      }
      if (!state.profiles) return;
      if (!state.profiles.length) { grid.append(node("p", "No verified TMDb photographs available.")); return; }
      state.profiles.forEach((photo, index) => {
        const choice = node("button", `Choose photo ${index + 1}`, "secondary-button"); choice.type = "button";
        choice.addEventListener("click", () => choose(photo, index));
        const image = node("img"); image.src = photo.preview_url; image.alt = `TMDb photo ${index + 1} of ${person.name}`; image.loading = "lazy";
        const validSize = Number.isSafeInteger(photo.width) && photo.width > 0 && Number.isSafeInteger(photo.height) && photo.height > 0;
        const size = validSize ? `${photo.width} × ${photo.height} px${photo.width < 1000 || photo.height < 1500 ? " · May need upscaling" : ""}` : "Dimensions unavailable";
        choice.append(node("span", size, "processing-photo-size"));
        if ((person.job?.evaluated_sources || []).some((saved) => saved.path === photo.path)) choice.append(node("span", "Previously evaluated TMDb path; bytes are checked after selection.", "processing-photo-size"));
        choices.push([choice, photo]); choice.prepend(image); grid.append(choice);
      });
    }
    async function loadProfiles(force = false) {
      if (state.loadPromise) return state.loadPromise;
      if (state.profiles && !force) return;
      if (!member || busy) { state.error = "Verify membership and wait for the current action before loading photos."; update(); return; }
      const epoch = authorizationEpoch; state.loading = true; state.error = ""; update();
      state.loadPromise = (async () => {
        try {
          const data = await photoRequest(async () => {
            if (!member || epoch !== authorizationEpoch) await waitForPhotoMembership(epoch);
            return api(`/api/people/tmdb-${person.tmdb_id}/processing/photos`);
          });
          if (!member || epoch !== authorizationEpoch) await waitForPhotoMembership(epoch);
          state.profiles = data.profiles;
          if (state.draw) state.draw();
        } catch (error) { state.error = `Photos could not be loaded: ${error.message || "Please retry."}`; }
        finally { state.loading = false; state.loadPromise = null; if (state.update) state.update(); }
      })();
      return state.loadPromise;
    }
    const reloadPhotos = node("button", "Reload TMDb photographs", "secondary-button"); reloadPhotos.type = "button"; reloadPhotos.disabled = !person.claimant;
    reloadPhotos.addEventListener("click", () => loadProfiles(true));
    state.update = update; state.draw = () => { drawProfiles(); update(); };
    section.append(reloadPhotos, reloadProgress, grid, notice, policyLabel, reviewLink); drawProfiles(); update();
    return { section, open: () => person.claimant ? loadProfiles() : undefined };
  }
  function jobActions(area, job, onEvidence, onReject) {
    if (!job) return;
    if (job.head_chop_override) area.append(node("p", "A Maintainer allowed head-chop for this photo. Review the output carefully; it is not approved or published."));
    const history = node("details"); history.append(node("summary", "Processing history"));
    const historyList = node("ol");
    history.append(button("Load history", async () => {
      const data = await api(`/api/people/jobs/${job.id}/history`);
      historyList.replaceChildren(...data.events.map((event) => node("li", `${new Date(event.occurred * 1000).toLocaleString()} · ${event.event.replaceAll("_", " ")} · ${event.actor}`)));
    }), historyList);
    if (job.recovery_of) history.append(button("Load original attempt history", async () => {
      const data = await api(`/api/people/jobs/${job.recovery_of}/history`);
      historyList.replaceChildren(...data.events.map((event) => node("li", `${new Date(event.occurred * 1000).toLocaleString()} · ${event.event.replaceAll("_", " ")} · ${event.actor}`)));
    }));
    area.append(history);
    const previous = node("details"); previous.append(node("summary", "Previous jobs"));
    const previousList = node("div");
    previous.append(button("Load previous jobs", async () => {
      const data = await api(`/api/people/tmdb-${job.tmdb_id}/processing`);
      previousList.replaceChildren();
      for (const old of data.jobs.filter((item) => item.id !== job.id)) {
        const entry = node("details"); entry.append(node("summary", `${new Date(old.created * 1000).toLocaleString()} · ${old.status}`));
        const events = node("ol");
        entry.append(button("Load technical events", async () => {
          const historyData = await api(`/api/people/jobs/${old.id}/history`);
          events.replaceChildren(...historyData.events.map((event) => node("li", `${new Date(event.occurred * 1000).toLocaleString()} · ${event.event.replaceAll("_", " ")} · ${event.actor}`)));
        }), events); previousList.append(entry);
      }
      if (!previousList.children.length) previousList.append(node("p", "No previous jobs."));
    }), previousList); area.append(previous);
    if (job.status === "Queued") area.append(button("Renew dispatch authority", async () => {
      if (!await window.ConfirmDialog.show({ title: "Renew dispatch authority", message: `Authorize the unchanged queued input ${job.input_sha256} using your current membership? The owner and original dispatcher remain recorded.`, confirmText: "Renew authority" })) return;
      await post(`/api/people/jobs/${job.id}/reauthorize`, { input_sha256: job.input_sha256 }); await load();
    }));
    if (["Queued", "Processing"].includes(job.status)) area.append(button("Cancel job", async () => {
      if (!await window.ConfirmDialog.show({ title: "Cancel processing", message: "Cancel this exact job and fence its current worker attempt? Claims and saved evidence are preserved.", confirmText: "Cancel job" })) return;
      await post(`/api/people/jobs/${job.id}/cancel`, {}); invalidate(); await load();
    }));
    if (["Failed", "Cancelled"].includes(job.status) && job.attempts >= 3 && !job.can_recover_infrastructure) area.append(node("p", "Processing needs attention. Choose another photograph or ask a Maintainer for help."));
    if (maintainer && job.can_recover_infrastructure) area.append(button("Retry processing", async () => {
      if (!await window.ConfirmDialog.show({ title: "Retry processing", message: "Retry this technical failure with the same photograph and settings? Resolve any worker or memory issue first. Previous attempts remain in history. Quality checks and approval are still required.", confirmText: "Retry processing" })) return;
      await post(`/api/people/jobs/${job.id}/recover-infrastructure-failure`, { input_sha256: job.input_sha256, confirmation: "infrastructure_failure" }); invalidate(); await load();
    }));
    if (job.status === "Cancelled" && job.attempts < 3) area.append(button("Resume cancelled processing", async () => {
      if (!await window.ConfirmDialog.show({ title: "Resume processing", message: "Resume this cancelled job with its original photograph and settings? Its previous attempts remain in history.", confirmText: "Resume processing" })) return;
      await post(`/api/people/jobs/${job.id}/retry`, { input_sha256: job.input_sha256 }); invalidate(); await load();
    }));
    if (job.status === "Completed") {
      const approvalStatus = job.rejected ? "Rejected for replacement. Choose a different TMDb photograph, then review and submit."
        : job.approval_integrity_failed ? "The saved approval needs attention. Check the integrity of the source and output files."
          : job.publication_status ? "Processing and Maintainer review are complete. The artwork is approved."
            : job.approved ? "Approved and ready for a Maintainer to authorize publication."
              : "Processing is complete. Approval is pending Maintainer review.";
      area.append(node("p", approvalStatus));
      if (job.publication_status || job.approved) {
        const publication = node("div"); publication.setAttribute("aria-live", "polite");
        const showPublication = async () => {
          const data = await api(`/api/people/jobs/${job.id}/publication`);
          publication.replaceChildren();
          if (!data.publication) { publication.append(node("p", "Ready to publish. A Maintainer must authorize publication.")); return; }
          const value = data.publication;
          publication.append(node("h4", "GitHub Publishing"), node("p", publicationLabels[value.status] || "Publication status unavailable"));
          const codes = new Set();
          if (value.error) codes.add(value.error);
          for (const [kind, target] of Object.entries(value.targets)) {
            const batch = target.batch;
            const details = node("p", `${outputLabel(kind)} · ${targetLabels[target.state] || "Status unavailable"}`);
            if (batch) {
              details.append(node("span", ` · Batch ${batch.id} · ${batchLabels[batch.status] || "Status unavailable"}`));
              if (batch.error) {
                details.append(node("span", ` · ${batch.error}`));
                codes.add(batch.error);
              }
            }
            const prs = new Set([batch?.pr, target.receipt?.pr].filter(Boolean));
            for (const pr of prs) {
              const link = node("a", ` PR #${pr}`);
              link.href = `https://github.com/${target.repository}/pull/${pr}`;
              link.target = "_blank"; link.rel = "noopener noreferrer"; details.append(link);
            }
            publication.append(details);
          }
          if (value.status === "needs_attention") {
            for (const code of codes) {
              const help = Object.hasOwn(publicationHelp, code) ? publicationHelp[code] : "Review the affected GitHub target and batch before retrying.";
              publication.append(node("p", `${code} · ${help}`));
            }
            if (!maintainer) publication.append(node("p", "A Maintainer can retry publication after reviewing the issue."));
          }
          if (maintainer && value.status === "needs_attention" && !job.approval_integrity_failed) publication.append(button("Retry publication", async () => {
            if (!await window.ConfirmDialog.show({ title: "Retry publication", message: "Retry the existing publication with the approved images? This can resume a shared repository batch. Existing PRs and receipts are kept.", confirmText: "Retry publication" })) return;
            await post(`/api/people/publications/${value.id}/retry`, { confirmation: "retry" });
            await load();
            element("message").textContent = "Publication retry requested.";
          }));
        };
        if (maintainer && !job.publication_status && (individual || availableActions().includes("publish-selected"))) area.append(button("Publish", async () => {
          if (await confirmPublication({ jobs: [{ job_id: job.id, revision: job.result_revision }] }, "Publish artwork")) await showPublication();
        }));
        area.append(button("Show publication status", showPublication), publication);
      }
      if (!job.rejected && !job.publication_status) area.append(button("Reject result and choose another photo", async () => {
        if (!await window.ConfirmDialog.show({ title: "Reject result", message: "Reject this exact result so you can select another TMDb photograph? The result and its evidence will be kept; no new job is submitted yet.", confirmText: "Reject result" })) return;
        await post(`/api/people/jobs/${job.id}/reject`, { revision: job.result_revision });
        onReject?.();
        invalidate({ keepResultReview: Boolean(onReject) });
        await load();
      }));
      for (const kind of ["original", "transparent"]) {
        const view = node("button", `View ${kind}`, "secondary-button"); view.type = "button"; view.setAttribute("aria-haspopup", "dialog");
        view.addEventListener("click", () => openImage(job, kind)); area.append(view);
      }
    }
    if (["Completed", "Requires review"].includes(job.status)) {
      if (job.status === "Requires review" && !maintainer) area.append(node("p", "A Maintainer must decide whether to allow a head-chop exception. You can choose and submit a different verified TMDb photograph."));
      if (maintainer && job.status === "Requires review" && job.head_chop_candidates?.length) {
        const eligibility = node("p"); eligibility.setAttribute("role", "status"); eligibility.setAttribute("aria-live", "polite");
        const exception = button("Process with head-chop exception", async () => {
          if (galleries.get(job.tmdb_id)?.staging) throw new Error("Wait for the selected photograph to finish staging.");
          const stage = stages.get(job.tmdb_id);
          if (!stage) { element("message").textContent = "Choose a TMDb photograph first."; return; }
          if (!await window.ConfirmDialog.show({ title: "Process with head-chop exception", message: "Process this photograph despite the head-chop failure? Other photographs may not have been checked. Colour and transparency must still pass. This decision will be recorded; nothing will be approved or published.", confirmText: "Process with exception" })) return;
          await post(`/api/people/jobs/${job.id}/head-chop-override`, { revision: job.result_revision, stage_id: stage, confirmation: "head_chop_exception" });
          invalidate(); await load();
        });
        const gallery = galleryFor(job.tmdb_id);
        gallery.qaUpdate = () => {
          const hasStage = stages.has(job.tmdb_id), eligible = hasStage && job.head_chop_candidates.includes(gallery.confirmedSha);
          exception.disabled = !eligible || gallery.staging || gallery.stageFailed;
          eligibility.textContent = gallery.staging ? "Selecting photograph…" : gallery.stageFailed ? "Choose and verify the photograph again before proceeding." : eligible ? (inQAReview() ? "This exact photo is eligible for a Maintainer head-chop exception. Review selected QA choices to proceed with the batch." : "This exact photo is eligible for a Maintainer head-chop exception.") : hasStage ? "The selected photo does not match an eligible evaluated photo's saved bytes. Select a saved evaluated photo in the photograph picker, or choose a different photo for normal processing." : "Select a saved evaluated photo in the photograph picker to check eligibility, or choose a different photo for normal processing.";
        };
        gallery.qaUpdate(); area.append(eligibility, exception);
      } else if (maintainer && job.status === "Requires review") {
        area.append(node("p", "No evaluated photo qualifies for a head-chop exception. Choose another verified TMDb photo, or review the quality evidence."));
      }
      const evidence = node("section", undefined, "processing-result-review");
      let evidenceLoaded = false;
      const loadEvidence = async () => {
        if (evidenceLoaded) return;
        const data = await api(`/api/people/jobs/${job.id}/review`);
        evidence.replaceChildren();
        const explanation = job.head_chop_override
          ? "A Maintainer accepted the head-chop warning. Colour and transparency passed; inspect the artwork before approval."
          : data.source_changed
          ? "The worker replaced the submitted photograph after quality rejection. Compare the original and final sources and every decision below."
          : data.outcome === "succeeded" ? "The submitted photograph passed the required quality checks."
            : "Quality checks did not pass; no defective output was selected. Choose another photo or ask a Maintainer to review the failure; alternative discovery may be incomplete.";
        evidence.append(node("p", explanation), node("p", "Worker QA is evidence for review, never Maintainer approval or publication."));
        if (data.replacement) evidence.append(node("p", "Replacement review: both existing canonical images remain unchanged until a later publication decision."));
        if (data.approved) evidence.append(node("p", `Approved by ${data.approval?.name || "Maintainer"}. A separate publication authorization is required.`));
        else if (data.approval_recorded) evidence.append(node("p", "The saved approval is not ready to publish because its artifacts could not be verified."));
        const outputs = node("div", undefined, "processing-output-grid");
        for (const kind of ["original", "transparent"]) outputs.append(outputPreview(job, kind, data.outputs[kind]));
        evidence.append(outputs);
        const technical = node("details", undefined, "processing-technical");
        technical.append(node("summary", "Technical details"));
        function sourcePreview(label, source) {
          if (!source) return;
          const figure = node("figure");
          const image = node("img"); image.alt = label; image.hidden = true; image.loading = "lazy";
          const error = node("p", "Image unavailable. Retry preview."); error.hidden = true;
          const retry = node("button", "Retry source preview", "secondary-button"); retry.type = "button"; retry.hidden = true;
          const loadSource = () => { error.hidden = true; retry.hidden = true; image.hidden = false; image.removeAttribute("src"); image.src = `/api/people/jobs/${job.id}/sources/${source.sha256}`; };
          image.addEventListener("error", () => { image.hidden = true; error.hidden = false; retry.hidden = false; });
          retry.addEventListener("click", loadSource);
          figure.append(node("figcaption", label), image, error, retry); evidence.append(figure); technical.append(node("code", source.sha256)); loadSource();
        }
        sourcePreview("Originally submitted photograph", data.original_source);
        sourcePreview("Final selected source photograph", data.sources.find((source) => source.sha256 === data.selected_source_sha256));
        const list = node("ol");
        for (const item of data.candidate_evaluations) {
          const source = data.sources.find((candidate) => candidate.sha256 === item.source_sha256);
          const origin = source?.provenance;
          const line = node("li");
          const label = item.source_sha256 === data.original_source?.sha256 ? "Original photograph" : origin?.kind === "tmdb" ? "Alternative TMDb photograph" : "Alternative photograph";
          line.append(node("p", `${label} — ${item.decision === "accepted" ? "accepted" : "rejected"}. ${candidateReason(item.reason)}`));
          const failures = Object.entries(item.qa).filter(([key, value]) => key !== "face_crop" && value === "failed");
          if (failures.length) line.append(node("p", `Quality failures: ${failures.map(([key]) => key.replaceAll("_", " ")).join(", ")}`));
          line.append(node("p", `Head chop: ${item.qa.head_chop} · Colour: ${item.qa.color} · Alpha: ${item.qa.alpha}`));
          const raw = node("p", `${item.source_sha256} · TMDb ${origin?.tmdb_id || data.tmdb_id}${origin?.path ? ` · ${origin.path}` : ""} · ${Object.entries(item.qa).map(([key, value]) => `${key === "head_chop" ? "head chop after background removal" : key === "face_crop" ? "face/crop diagnostic (report-only)" : key}: ${value}`).join(" · ")}`);
          technical.append(raw);
          list.append(line);
        }
        evidence.append(node("h3", "Evaluated photographs (worker-reported QA)"), list);
        for (const kind of ["original", "transparent"]) if (data.outputs[kind]) technical.append(node("p", `${outputLabel(kind)} SHA-256: ${data.outputs[kind].sha256}`));
        technical.append(node("p", `Immutable revision: ${data.revision}`), node("p", "Any later approval must bind this revision and its exact original source, selected source and output hashes."), node("code", JSON.stringify(data.approval_binding)));
        evidence.append(technical);
        if (onEvidence && job.status === "Completed" && !job.rejected && !data.approved && !data.approval_recorded && data.outcome === "succeeded" && data.revision && data.approval_binding) onEvidence(data);
        if (!onEvidence && maintainer && job.status === "Completed" && !job.rejected && !data.approved && !data.approval_recorded) evidence.append(button("Approve exact result", async () => {
          if (!await window.ConfirmDialog.show({ title: "Approve artwork", message: "Approve these exact source and output images for future publication? This does not publish them.", confirmText: "Approve artwork" })) return;
          await post(`/api/people/jobs/${job.id}/approve`, { revision: data.revision, approval_binding: data.approval_binding });
          invalidate(); await load();
        }));
        evidenceLoaded = true;
      };
      area.append(button("Review processing evidence", loadEvidence), evidence);
      return loadEvidence;
    }
  }
  function workflowStepper(person) {
    const phases = [["Requested", "Human"], ["Claimed", "Human"], ["Choose photo and verify artwork", "Human"], ["Queued", "Logscan"], ["Processing", "AI worker"], ["Awaiting review", "Maintainer"], ["Approved", "Maintainer"], ["Ready to publish", "Logscan"], ["GitHub Publishing", "GitHub"], ["Published", "GitHub"]];
    const state = person.workflow || "Unclaimed";
    const index = { Unclaimed: 1, Claimed: 1, "Review existing artwork": 1, "Ready to process": 2, Queued: 3, Processing: 4, "Requires QA intervention": 5, "Awaiting review": 5, "Approved / Ready to publish": 7, "Publishing": 8, "PRs awaiting merge": 8, "Partially merged": 8, [publicationAttention]: 8, "Published": 9, "Failed / Needs attention": 4 }[state] ?? 0;
    const blocked = ["Requires QA intervention", publicationAttention].includes(state);
    const steps = node("ol", undefined, "processing-workflow");
    phases.forEach(([label, role], position) => {
      const item = node("li", undefined, position < index ? "done" : position === index ? (state === "Failed / Needs attention" ? "failed" : blocked ? "blocked" : "active") : "pending");
      item.append(node("span", label), node("small", position === index && state === publicationAttention ? "Needs attention" : role));
      if (position === index) item.setAttribute("aria-current", "step");
      steps.append(item);
    });
    const details = node("details");
    details.append(node("summary", "View workflow"), steps);
    details.open = openWorkflows.has(person.tmdb_id);
    details.addEventListener("toggle", () => {
      if (details.open) openWorkflows.add(person.tmdb_id);
      else openWorkflows.delete(person.tmdb_id);
    });
    return details;
  }
  function maintainerStatus(person) {
    const publication = person.job?.publication_status;
    const publicationGuidance = {
      queued: "Publication authorized. Waiting for the publisher to open draft PRs.",
      publishing: "The publisher is preparing the GitHub PRs.",
      awaiting_merge: "Review the GitHub PRs.",
      partially_merged: "Review the remaining GitHub PR.",
      needs_attention: "Open publication status to see which target needs attention.",
    };
    if (publication) return [publicationLabels[publication] || "Publication status unavailable", publicationGuidance[publication]];

    const status = {
      [awaitingReview]: [maintainerReviewLabel, "Review the generated artwork and approve or reject it."],
      "Approved / Ready to publish": ["Ready to publish", "Preview and confirm publication."],
      "Requires QA intervention": ["Needs attention", "Review the quality failure and choose the next action."],
      "Failed / Needs attention": ["Needs attention", "Inspect the processing failure and decide whether to retry."],
    };
    return status[person.workflow] || [person.workflow || person.job?.status || "Not queued"];
  }
  function render() {
    for (const state of galleries.values()) { state.update = null; state.draw = null; }
    checkboxes.clear();
    const reviewQueue = inMaintainerReview();
    const actions = availableActions();
    const canPrepareSource = actions.includes("review");
    const container = element("rows"); container.replaceChildren();
    container.classList.toggle("processing-review-choices", reviewQueue);
    rows.forEach((person) => {
      const card = node("article", undefined, "processing-row");
      const title = node("label");
      if (!individual) {
        const checkbox = node("input"); checkbox.type = "checkbox"; checkbox.checked = selected.has(person.tmdb_id);
        checkboxes.set(person.tmdb_id, checkbox);
        checkbox.addEventListener("change", () => { try { selected.toggle(person.tmdb_id, checkbox.checked); if (!checkbox.checked) replacements.delete(person.tmdb_id); invalidate(); count(); sync(); } catch (error) { checkbox.checked = false; element("message").textContent = error.message; } });
        title.append(checkbox);
      }
      title.append(node("strong", `${person.name} · TMDb ${person.tmdb_id}`));
      if (reviewQueue) {
        card.append(title);
        container.append(card);
        return;
      }
      const current = person.job;
      const gallery = galleries.get(person.tmdb_id);
      if (gallery?.qaCandidate && (current?.id !== gallery.qaCandidate.job || current?.result_revision !== gallery.qaCandidate.revision)) gallery.qaCandidate = null;
      const canReviewQuality = appliedStatus === "Action required" && current?.status === "Requires review";
      const canChooseSource = (canPrepareSource || canReviewQuality) && !current?.publication_status
        && (!current || current.rejected || ["Failed", "Cancelled", "Requires review"].includes(current.status));
      const requestDetails = individual ? card : node("details", undefined, "processing-disclosure");
      if (!individual) {
        requestDetails.append(node("summary", "Request details"));
        requestDetails.open = openRequests.has(person.tmdb_id);
        requestDetails.addEventListener("toggle", () => {
          if (requestDetails.open) openRequests.add(person.tmdb_id);
          else openRequests.delete(person.tmdb_id);
        });
      }
      const status = current?.publication_status ? `GitHub Publishing · ${publicationLabels[current.publication_status] || "Status unavailable"}`
        : { "Requires review": maintainer ? "Needs photo review" : "Awaiting Maintainer decision", Queued: "Processing", Failed: "Processing failed" }[current?.status] || current?.status || "Not queued";
      if (maintainer && !individual) {
        const [headline, guidance] = maintainerStatus(person);
        card.append(title, node("h4", headline), node("p", `Claimant: ${person.claimant || "Unclaimed"}`));
        if (guidance) requestDetails.append(node("p", guidance));
        requestDetails.append(workflowStepper(person));
      } else card.append(title, node("p", `Claimant: ${person.claimant || "Unclaimed"}${maintainer || individual ? ` · ${status}` : ""}`));
      if (canChooseSource) requestDetails.append(node("p", person.artwork_classification === "existing_cached" ? "Existing artwork recorded; review it before requesting replacement." : person.artwork_classification === "partial_cached" ? "One output is recorded as missing. Check current artwork; missing-output-only processing is not available yet." : "Both repositories are checked automatically during request review. Use Review existing artwork to inspect the current images or prepare a replacement."));
      if (!person.claimant && (individual || actions.includes("claim-selected"))) requestDetails.append(button("Claim work", async () => {
        if (!await window.ConfirmDialog.show({ title: "Claim work", message: `Claim ${person.name} for yourself?`, confirmText: "Claim work" })) return;
        const result = await post(`/api/people/tmdb-${person.tmdb_id}/claim`, {});
        window.PeopleOwnership?.claimed?.(person.tmdb_id, result);
        invalidate(); await load();
      }));
      if (person.claimant && (person.is_owner || maintainer) && (individual || actions.includes("unclaim-selected"))) requestDetails.append(button(person.is_owner ? "Unclaim work" : "Release another user's claim", async () => {
        const action = person.is_owner ? "unclaim" : "maintainer_unclaim";
        const actionTitle = person.is_owner ? "Unclaim work" : "Release another user's claim";
        if (!await window.ConfirmDialog.show({ title: actionTitle, message: `${actionTitle}: ${person.name}? Active processing jobs will not be cancelled.`, confirmText: actionTitle })) return;
        await changeOwnership(action, [person.tmdb_id], person.is_owner ? undefined : person.claim_version);
      }));
      if (member && (canChooseSource || appliedStatus === "all")) {
        const existing = node("section");
        const progress = node("span", "", "processing-action-progress");
        progress.setAttribute("role", "status"); progress.setAttribute("aria-live", "polite");
        const artworkButton = button("Review existing artwork", async () => {
          progress.dataset.loading = "true"; progress.textContent = "Checking existing artwork…";
          try {
          const data = await api(`/api/people/tmdb-${person.tmdb_id}/processing/artwork`);
          artworkButton.textContent = data.classification === "unknown" ? "Retry artwork verification" : "Review existing artwork";
          existing.replaceChildren(node("p", data.classification === "existing" ? "Both canonical images already exist. They remain unchanged until a later authorized publication." : data.classification === "partial" ? "One canonical image is missing. Missing-output-only processing is not supported by this worker yet; the existing image will not be regenerated." : data.classification === "missing" ? "Both canonical images are missing; ordinary processing may be reviewed." : "Canonical inventory is unverified; processing is blocked until verified."));
          for (const [kind, label] of [["primary", "Original JPEG"], ["transparent", "Transparent PNG"]]) {
            const source = data.styles[kind];
            existing.append(node("p", `${label}: ${source.status}`));
            if (source.image_url) { const link = node("a", `View existing ${label}`); link.href = source.image_url; link.target = "_blank"; link.rel = "noopener noreferrer"; existing.append(link); }
          }
          if (data.can_replace && canPrepareSource && canChooseSource) existing.append(button("Prepare replacement", async () => {
            if (!await window.ConfirmDialog.show({ title: "Prepare replacement", message: `Prepare replacement JPEG and PNG for ${data.name}? Existing repository images will stay unchanged. Processing does not approve or publish.`, confirmText: "Prepare replacement" })) return;
            replacements.add(person.tmdb_id); selected.add([person.tmdb_id]); invalidate(); count(); sync();
            existing.append(node("p", "Replacement selected. Review sources before submitting; publication is separate."));
          }));
          } catch (error) {
            artworkButton.textContent = "Retry artwork verification";
            existing.replaceChildren(node("p", "Artwork verification could not complete. Retry when the service is available."));
            throw error;
          } finally { progress.dataset.loading = "false"; progress.textContent = ""; }
        });
        requestDetails.append(artworkButton, progress, existing);
      }
      if (canChooseSource) {
        requestDetails.append(node("p", person.source_readiness || "The current TMDb photograph is checked before submission. Add missing photographs on TMDb."));
        const advanced = node("details"); const picker = photoPicker(person);
        advanced.append(node("summary", "Choose a TMDb photograph"), picker.section);
        advanced.open = openGalleries.has(person.tmdb_id);
        advanced.addEventListener("toggle", () => {
          if (advanced.open) { openGalleries.add(person.tmdb_id); return picker.open(); }
          openGalleries.delete(person.tmdb_id);
        });
        requestDetails.append(advanced);
      }
      if (person.job) {
        const details = node("details");
        details.open = !canChooseSource || person.job.status === "Requires review";
        details.append(node("summary", person.job.publication_status ? "Review publication and approved artwork" : "Review processing and next actions"));
        details.append(node("p", `Submitted by: ${person.job.submitted_by || "Earlier submission"} · Worker attempts: ${person.job.attempts}${person.job.error ? ` · ${person.job.error}` : ""}`));
        jobActions(details, person.job); requestDetails.append(details);
      }
      if (!individual && requestDetails.children.length > 1) card.append(requestDetails);
      container.append(card);
    });
    element("page").textContent = individual ? "Your claimed request" : `Page ${page} of ${totalPages}`;
    count(); sync();
  }
  async function load() {
    const current = ++generation;
    if (individual) {
      const data = await api(`/api/people/tmdb-${individual.tmdb_id}/processing`);
      if (current !== generation || !member) return;
      rows = [{ ...individual, claimant: data.claimant, job: data.jobs[0] }];
      element("message").textContent = "Stage an image or review the current TMDb profile before submitting your claimed work.";
    } else {
      const query = filters(); query.set("page", page);
      const data = await api(`${inventoryPath()}?${query}`);
      if (current !== generation || !member) return;
      rows = data.people; totalPages = data.total_pages;
      appliedStatus = query.get("status") || "all";
      appliedClaim = query.get("claim") || "all";
      if (page > totalPages) {
        page = totalPages;
        return load();
      }
      activeCountQuery = query.toString();
      showCounts(data.counts);
      const showingUnclaimed = appliedClaim === "unclaimed" && appliedStatus === "all";
      for (const [id, status] of statusViews) {
        element(id).setAttribute("aria-pressed", String(!showingUnclaimed && appliedStatus === status));
      }
      element("unclaimed").setAttribute("aria-pressed", String(showingUnclaimed));
      scheduleCounts();
      element("message").textContent = inMaintainerReview()
        ? `${data.total} awaiting review`
        : maintainer ? `${data.total} requests${data.paused ? " · Queue paused" : ""}. Eligibility is checked at review and submission.` : `${data.total} requests. Select requests to manage claims.`;
    }
    render();
  }
  async function waitForReviewMembership(current) {
    if (current !== generation || !opened) throw new Error("Review selection changed. Review again.");
    if (!member && membershipState === "verifying") {
      const status = element("review-status");
      const previous = status.textContent;
      status.textContent = "Waiting for the automatic Discord membership refresh to finish…";
      await waitForMembershipRefresh();
      if (member && current === generation && opened) status.textContent = previous;
    }
    if (!member || current !== generation || !opened) throw new Error("Verification changed. Review again after verifying Discord membership.");
  }
  async function reviewSelected() {
    if (!member) throw new Error("Verify current Discord membership before reviewing requests.");
    if (selected.ids().some((id) => galleries.get(id)?.staging)) throw new Error("Wait for selected photographs to finish staging before review.");
    invalidate();
    const ids = selected.ids();
    if (!ids.length) throw new Error("Select at least one request.");
    const container = element("review-rows"); container.replaceChildren();
    const current = generation;
    const status = element("review-status");
    element("review-panel").hidden = false;
    element("request-list").open = false;
    focusSection(element("review-title"));
    let checked = 0;
    let blocked = 0;
    let failure = "";
    const ordinary = [];
    for (const id of ids) {
      if (!inQAReview()) {
        ordinary.push(id);
        continue;
      }
      const gallery = galleries.get(id);
      const stage = gallery?.stageFailed ? null : stages.get(id);
      const choice = gallery?.qaCandidate;
      if (stage && choice?.stage_id === stage) {
        const card = node("article", undefined, "processing-row");
        card.append(node("strong", `${choice.name} · TMDb ${id}`));
        const image = node("img"); image.src = `/api/people/processing/sources/${choice.stage_id}`; image.alt = `Selected photo for ${choice.name}`; image.loading = "lazy";
        card.append(node("p", "Eligible for head-chop exception"), node("p", `Claimant: ${choice.claimant || "Claimed"}`), image,
          node("p", "The worker recorded a head-chop failure for this exact photograph. Colour and transparency passed. Only this photograph will be processed."));
        container.append(card);
        qaReviews.push(choice);
        checked++;
      } else if (stage) {
        ordinary.push(id);
      } else {
        const person = rows.find((row) => row.tmdb_id === id);
        const card = node("article", undefined, "processing-row");
        card.append(node("strong", `${person?.name || "Person"} · TMDb ${id}`),
          node("p", "Choose and verify a TMDb photograph before proceeding."));
        container.append(card);
        checked++;
        blocked++;
      }
    }
    for (const group of chunks(ordinary)) {
      const checking = `Checking requests ${checked + 1}–${checked + group.length} of ${ids.length}…`;
      const staged = Object.fromEntries(group.filter((id) => stages.has(id)).map((id) => [id, stages.get(id)]));
      const modes = Object.fromEntries(group.filter((id) => stages.has(id) && sourceModes.has(id)).map((id) => [id, sourceModes.get(id)]));
      const replacementIds = group.filter((id) => replacements.has(id));
      let result;
      try {
        if (!member || current !== generation || !opened) await waitForReviewMembership(current);
        status.textContent = checking;
        result = await post("/api/people/processing/review", { ids: group, stages: staged, processing_mode: element("mode").value || "automatic_recovery", ...(Object.keys(modes).length ? { source_modes: modes } : {}), ...(replacementIds.length ? { replacement_ids: replacementIds } : {}) });
        if (!member || current !== generation || !opened) await waitForReviewMembership(current);
      } catch (error) {
        if (!member || current !== generation) {
          reviews = [];
          qaReviews = [];
          container.replaceChildren();
          status.textContent = "Verification changed. Verify Discord membership and review again.";
          throw error;
        }
        failure = error.name === "AbortError" ? "Verification timed out." : error.message;
        break;
      }
      reviews.push({ ...result, key: crypto.randomUUID() });
      result.people.forEach((person) => {
        const card = node("article", undefined, "processing-row");
        card.append(node("strong", `${person.name || "Person"} · TMDb ${person.tmdb_id}`));
        if (person.eligible) {
          const image = node("img"); image.src = `/api/people/processing/sources/${person.stage_id}`; image.alt = `Selected source for ${person.name}`; image.loading = "lazy";
          if (inQAReview()) card.append(node("p", "Eligible for ordinary processing with the selected source"));
          card.append(node("p", `Claimant: ${person.claimant} · Source: ${person.origin === "tmdb" ? "TMDb profile" : "replacement"}`), image);
          if (person.replacement) card.append(node("p", "Replacement: both existing repository images remain unchanged until a later authorized publication."));
          if (person.colour_hint === "low_saturation") card.append(node("p", "This source may be monochrome; the worker will check it."));
          else if (person.colour_hint === "colour_detected") card.append(node("p", "Colour detected in the source; worker quality checks still apply."));
          card.append(node("p", person.processing_mode === "strict_source" ? "Only this photograph will be used." : "If needed, another verified TMDb photograph may be used."));
          const details = node("details"); details.append(node("summary", "Technical details"), node("code", person.sha256), node("p", `Original JPEG: ${person.inventory.primary.status} · Transparent PNG: ${person.inventory.transparent.status}`), node("p", person.tmdb_path || "Source path not recorded")); card.append(details);
        } else {
          card.append(node("p", `Not eligible: ${person.error}`));
          if (person.retry_artwork_verification) card.append(button("Retry artwork verification", reviewSelected));
        }
        container.append(card);
      });
      checked += group.length;
    }
    const people = reviews.flatMap((review) => review.people);
    const ordinaryEligible = people.filter((person) => person.eligible).length;
    const eligible = ordinaryEligible + qaReviews.length;
    const summary = `${checked} of ${ids.length} checked · ${eligible} eligible · ${people.length - ordinaryEligible + blocked} need attention.`;
    const next = eligible ? inQAReview()
      ? `${qaReviews.length} head-chop exception${qaReviews.length === 1 ? "" : "s"} · ${ordinaryEligible} ordinary ${ordinaryEligible === 1 ? "retry" : "retries"}. Check the reviewed choices, then choose Proceed with reviewed QA choices.`
      : "Check the reviewed sources, then choose Submit for processing." : "Return to selection to address any issues and review again.";
    status.textContent = failure
      ? `${summary} ${failure} ${ids.length - checked} requests could not be checked. ${next} Unchecked requests remain selected for another review.`
      : `${summary} ${next}`;
    element("message").textContent = status.textContent;
  }
  async function submitReviewed() {
    const current = generation;
    if (qaReviews.length) {
      if (!member || !maintainer) throw new Error("Maintainer access is required for QA exceptions.");
      const list = node("ul");
      for (const choice of qaReviews) list.append(node("li", `${choice.name} · TMDb ${choice.tmdb_id}`));
      const confirmed = await window.ConfirmDialog.show({
        title: "Proceed with reviewed QA choices",
        message: `Allow head-chop for ${qaReviews.length} exact selected photograph${qaReviews.length === 1 ? "" : "s"}? Colour and transparency must still pass. Any ordinary retries will use their reviewed source policy. Processed artwork requires its own review and publication decision.`,
        detail: list, confirmText: "Proceed with QA choices",
      });
      if (!confirmed) return;
      if (!member || current !== generation || !opened) await waitForReviewMembership(current);
      if (!maintainer) throw new Error("Maintainer access is required for QA exceptions.");
    }
    element("message").textContent = "Submitting reviewed requests…";
    const results = [];
    const names = new Map(reviews.flatMap((review) => review.people.map((person) => [person.tmdb_id, person.name])));
    for (const reviewed of reviews) {
      if (!member || current !== generation || !opened) await waitForReviewMembership(current);
      const result = await post("/api/people/processing/submit", { review_id: reviewed.review_id, idempotency_key: reviewed.key });
      if (!member || current !== generation || !opened) await waitForReviewMembership(current);
      results.push(...result.people);
      // Keep the same key after network failure or a partial multi-batch submit.
      element("message").textContent = results.map((person) => `${person.name || names.get(person.tmdb_id) || "Person"} · TMDb ${person.tmdb_id}: ${person.error || person.status}`).join(" · ");
    }
    for (const [index, choice] of qaReviews.entries()) {
      if (!member || current !== generation || !opened) await waitForReviewMembership(current);
      if (!maintainer) throw new Error("Maintainer access is required for QA exceptions.");
      element("review-status").textContent = `Authorizing head-chop exception ${index + 1} of ${qaReviews.length}…`;
      try {
        const outcome = await post(`/api/people/jobs/${choice.job}/head-chop-override`, { revision: choice.revision, stage_id: choice.stage_id, confirmation: "head_chop_exception" });
        if (!member || current !== generation || !opened) await waitForReviewMembership(current);
        results.push({ tmdb_id: choice.tmdb_id, name: choice.name, status: outcome.status || "Queued" });
      } catch (error) {
        // Unknown outcomes must retry the same immutable job/revision/source binding.
        if (!error.processingResponse || !member || current !== generation || !opened) throw error;
        results.push({ tmdb_id: choice.tmdb_id, name: choice.name, error: error.message });
      }
      element("message").textContent = results.map((person) => `${person.name || names.get(person.tmdb_id) || "Person"} · TMDb ${person.tmdb_id}: ${person.error || person.status}`).join(" · ");
    }
    const report = element("message").textContent;
    const failed = [...results.filter((person) => person.error), ...reviews.flatMap((review) => review.people.filter((person) => !person.eligible))];
    const reviewedIds = new Set([...qaReviews.map((choice) => choice.tmdb_id),
      ...reviews.flatMap((review) => review.people.map((person) => person.tmdb_id))]);
    const unchecked = selected.ids().filter((id) => !reviewedIds.has(id));
    invalidate(); selected.clear(); selected.add([...unchecked, ...failed.map((person) => person.tmdb_id)]);
    for (const person of results) if (!person.error) replacements.delete(person.tmdb_id);
    await load();
    element("message").textContent = `${report} · Processing does not approve or publish artwork.${unchecked.length ? ` ${unchecked.length} unchecked request${unchecked.length === 1 ? " remains" : "s remain"} selected for review.` : ""}`;
    if (failed.some((person) => person.retry_artwork_verification)) element("message").append(button("Retry artwork verification", reviewSelected));
    focusSection(element("message"));
  }
  async function confirmPublication(requestSelection, title) {
    if (!member || !maintainer) throw new Error("Maintainer access is required.");
    const preview = await post("/api/people/publications/plan", requestSelection);
    const detail = node("div");
    for (const [kind, repo] of Object.entries(preview.repositories)) {
      detail.append(node("h3", kind === "original" ? "JPEG batches" : "PNG batches"), node("p", repo.repository));
      for (const [index, batch] of repo.batches.entries()) {
        const files = node("details");
        files.append(node("summary", "PR " + (index + 1) + " · " + batch.files + " files · " + batch.bytes.toLocaleString() + " bytes"));
        const names = node("ul");
        for (const path of batch.paths) names.append(node("li", path));
        files.append(names);
        detail.append(files);
      }
    }
    if (preview.exclusions.length) {
      const excluded = node("details");
      excluded.append(node("summary", preview.exclusions.length + " excluded"));
      const reasons = node("ul");
      for (const item of preview.exclusions) reasons.append(node("li", (item.name || item.job_id) + " · " + item.reason));
      excluded.append(reasons);
      detail.append(excluded);
    }
    if (!preview.eligible) {
      await window.ConfirmDialog.show({ title, message: "No requests are eligible for publication.", confirmText: "Done", detail });
      return false;
    }
    const confirmed = await window.ConfirmDialog.show({
      title, detail, message: preview.eligible + " approved requests · " + preview.pr_count + " planned artwork PRs. The publisher checks both destinations before opening PRs.",
      confirmText: "Authorize publication",
    });
    if (!confirmed) return false;
    const result = await post("/api/people/publications/confirm", { selection: requestSelection, fingerprint: preview.fingerprint });
    element("message").textContent = `${result.authorized} queued for publication · ${result.pr_count} planned draft PRs. Watch Publishing for progress and PRs awaiting merge for review.`;
    return true;
  }
  async function showPublicationBatches(view = batchView, requestedPage = batchPage) {
    const epoch = authorizationEpoch;
    const current = generation;
    const requestId = ++batchRequest;
    const data = await api("/api/people/publications/batches?" + new URLSearchParams({ view, page: requestedPage }));
    if (!maintainer || !opened || epoch !== authorizationEpoch || current !== generation ||
        requestId !== batchRequest || !availableActions().includes("publication-batches")) return;
    const section = element("batch-progress");
    const snapshot = JSON.stringify([view, data]);
    if (!section.hidden && section.dataset.snapshot === snapshot) return;
    section.dataset.snapshot = snapshot;
    batchView = view;
    batchPage = data.page;
    batchPages = data.total_pages;
    element("batch-active").setAttribute("aria-pressed", String(view === "active"));
    element("batch-history").setAttribute("aria-pressed", String(view === "history"));
    element("batch-page").textContent = data.total
      ? "Page " + batchPage + " of " + batchPages + " · " + data.total + (data.total === 1 ? " batch" : " batches")
      : "0 batches";
    const batchRows = element("batch-rows");
    const expanded = new Set(Array.from(batchRows.children).flatMap((row) =>
      Array.from(row.children).filter((item) => item.open && item.dataset.batchId).map((item) => item.dataset.batchId)
    ));
    batchRows.replaceChildren();
    if (!data.batches.length) batchRows.append(node("p", view === "active" ? "No active publication batches." : "No publication history yet."));
    for (const batch of data.batches) {
      const row = node("article");
      row.className = "processing-row";
      const format = batch.kind === "transparent" ? "PNG" : "JPEG";
      row.append(node("strong", format + " · " + (batchLabels[batch.status] || "Status unavailable")));
      const progress = node("p", batch.verified + "/" + batch.people + " verified");
      if (batch.pr) {
        const link = node("a", " PR #" + batch.pr);
        link.href = "https://github.com/" + batch.repository + "/pull/" + batch.pr;
        link.target = "_blank"; link.rel = "noopener noreferrer";
        progress.append(link);
      }
      row.append(progress);
      const details = node("details");
      details.dataset.batchId = batch.id;
      details.open = expanded.has(batch.id);
      details.append(node("summary", batch.issues?.length ? "Batch details · " + batch.issues.length + " need attention" : "Batch details"));
      details.append(node("p", batch.repository), node("code", batch.id));
      if (batch.created) details.append(node("p", "Created " + new Date(batch.created * 1000).toLocaleString()));
      if (batch.issues?.length) {
        const issues = node("ul");
        for (const issue of batch.issues) issues.append(node("li", issue.path + " · " + issue.code));
        details.append(issues);
      }
      row.append(details);
      batchRows.append(row);
    }
    section.hidden = false;
    sync();
  }
  async function publishSelected() {
    const ids = selected.ids();
    if (!ids.length) throw new Error("Select approved requests first.");
    if (await confirmPublication({ person_ids: ids.map(Number) }, "Publish selected artwork")) {
      selected.clear();
      updateSelection();
      await showPublicationBatches("active", 1);
    }
  }
  async function publishAllEligible() {
    if (await confirmPublication({ all: true }, "Publish all eligible artwork")) {
      selected.clear();
      updateSelection();
      await showPublicationBatches("active", 1);
    }
  }
  async function reviewSelectedResults() {
    if (!maintainer) throw new Error("Maintainer access is required.");
    const ids = selected.ids();
    if (!ids.length) throw new Error("Select at least one request.");
    clearResultReview();
    const container = element("results-rows");
    element("results-panel").hidden = false;
    element("request-list").open = false;
    sync();
    focusSection(element("results-title"));
    const epoch = generation;
    const reviewAuthority = authorizationEpoch;
    for (const [index, id] of ids.entries()) {
      if (!member || !maintainer || epoch !== generation) throw new Error("Verification changed. Review the selection again.");
      element("results-progress").textContent = `Loading result ${index + 1} of ${ids.length}…`;
      const card = node("details", undefined, "processing-row processing-disclosure");
      const summary = node("summary", `TMDb ${id}`);
      card.append(summary);
      card.open = index === 0;
      container.append(card);
      try {
        const response = await api(`/api/people/tmdb-${id}/processing`);
        if (!member || !maintainer || epoch !== generation) throw new Error("Verification changed. Review the selection again.");
        const job = response.jobs?.[0];
        const labelText = `${job?.name || "Person"} · TMDb ${id}`;
        summary.textContent = labelText;
        if (!job || job.status !== "Completed" || job.rejected || job.approved) {
          summary.textContent = `${labelText} · No artwork awaiting review`;
          card.append(node("p", "This request has no unapproved completed result to review."));
          continue;
        }
        const label = node("label"); const mark = node("input"); mark.type = "checkbox"; mark.disabled = true;
        label.append(mark, node("span", " I inspected this result and want to approve it."));
        mark.addEventListener("change", () => {
          if (mark.checked) markedResults.add(job.id);
          else markedResults.delete(job.id);
          summary.textContent = mark.checked ? `${labelText} · Marked for approval` : labelText;
          sync();
        });
        const loadEvidence = jobActions(card, job, (data) => {
          if (!member || !maintainer || reviewAuthority !== authorizationEpoch || !Array.from(container.children).includes(card)) return;
          reviewedResults.set(job.id, { revision: data.revision, approval_binding: data.approval_binding, name: job.name, tmdb_id: id, mark, summary }); mark.disabled = false;
        }, () => {
          reviewedResults.delete(job.id);
          markedResults.delete(job.id);
          selected.toggle(id, false);
          const feedback = node("p", "Rejected. Choose a new photograph in the Processing Console.");
          feedback.setAttribute("role", "status");
          summary.textContent = `${labelText} · Rejected`;
          card.replaceChildren(summary, feedback);
        });
        card.append(label);
        await loadEvidence();
      } catch (error) {
        summary.textContent += " · Could not load";
        card.append(node("p", `TMDb ${id}: ${error.message}`));
      }
    }
    sync();
  }
  async function approveMarkedResults() {
    if (!maintainer || !markedResults.size) throw new Error("Mark at least one reviewed result for approval.");
    const ids = [...markedResults];
    if (!await window.ConfirmDialog.show({ title: "Approve reviewed artwork", message: `Approve ${ids.length} marked result${ids.length === 1 ? "" : "s"}? Each exact revision will be checked again. Nothing will be published.`, confirmText: "Approve marked results" })) return;
    const messages = [];
    let approved = false;
    for (const [index, job] of ids.entries()) {
      if (!member || !maintainer) throw new Error("Verification changed. Reverify before continuing.");
      element("approval-progress").textContent = `Approving result ${index + 1} of ${ids.length}…`;
      const item = reviewedResults.get(job);
      if (!item) continue;
      try {
        await post(`/api/people/jobs/${job}/approve`, { revision: item.revision, approval_binding: item.approval_binding });
        markedResults.delete(job); reviewedResults.delete(job);
        item.mark.checked = false; item.mark.disabled = true;
        item.summary.textContent = `${item.name || "Person"} · TMDb ${item.tmdb_id} · Approved`;
        selected.toggle(item.tmdb_id, false);
        approved = true;
        messages.push(`${item.name || "Person"} · TMDb ${item.tmdb_id}: Approved`);
      } catch (error) { messages.push(`${item.name || "Person"} · TMDb ${item.tmdb_id}: ${error.message}`); }
      element("approval-message").textContent = messages.join(" · ");
    }
    try {
      if (approved && inMaintainerReview() && !markedResults.size) await load();
      else await refreshCounts();
    } catch { /* Preserve per-person approval results if inventory is unavailable. */ }
    updateSelection();
  }
  async function changeOwnership(action, ids, expected) {
    const operation = { ids, action, ...(expected ? { expected_claimed_at: expected } : {}) };
    const signature = JSON.stringify(operation);
    if (!pendingOwnership || pendingOwnership.signature !== signature) pendingOwnership = { signature, key: crypto.randomUUID().replaceAll("-", "") };
    const result = await post("/api/people/ownership/batch", { ...operation, idempotency_key: pendingOwnership.key });
    pendingOwnership = null;
    invalidate();
    if (individual) { individual = null; opened = false; rows = []; sync(); }
    else await load();
    element("message").textContent = result.people.map((person) => `${person.name ? `${person.name} · ` : ""}TMDb ${person.tmdb_id}: ${person.error || (person.changed ? "Updated" : "Already claimed")}`).join(" · ");
    window.PeopleOwnership?.retry?.();
  }
  async function changeSelected(action) {
    const ids = selected.ids();
    if (!ids.length) throw new Error("Select at least one request.");
    const title = action === "claim" ? "Claim selected" : "Unclaim selected";
    if (!await window.ConfirmDialog.show({ title, message: `${title}: ${ids.length} requests? Only eligible requests will change. Active jobs will not be cancelled.`, confirmText: title })) return;
    await changeOwnership(action, ids);
  }
  element("open").addEventListener("click", () => run(async () => { if (!member) return; individual = null; opened = true; sync(); await load(); panel.scrollIntoView({ block: "start", behavior: "smooth" }); }));
  element("close").addEventListener("click", () => { opened = false; ++generation; resumeMembershipWaiters(); clearResultReview(); scheduleCounts(); sync(); });
  element("filters").addEventListener("submit", (event) => { event.preventDefault(); run(async () => { page = 1; selected.clear(); replacements.clear(); invalidate(); await load(); }); });
  for (const [id, status] of statusViews) {
    element(id).addEventListener("click", () => run(async () => {
      const alreadySelected = !(appliedClaim === "unclaimed" && appliedStatus === "all") && appliedStatus === status;
      element("status").value = alreadySelected ? "all" : status;
      if (id === "all" || element("claim").value === "unclaimed") element("claim").value = "all";
      page = 1; selected.clear(); replacements.clear(); invalidate(); await load();
    }));
  }
  element("unclaimed").addEventListener("click", () => run(async () => {
    const alreadySelected = appliedClaim === "unclaimed" && appliedStatus === "all";
    element("status").value = "all"; element("claim").value = alreadySelected ? "all" : "unclaimed";
    page = 1; selected.clear(); replacements.clear(); invalidate(); await load();
  }));
  element("prev").addEventListener("click", () => run(async () => { page = Math.max(1, page - 1); await load(); }));
  element("next").addEventListener("click", () => run(async () => { page = Math.min(totalPages, page + 1); await load(); }));
  element("refresh").addEventListener("click", async () => {
    if (manualRefreshPending || busy || !member) return;
    manualRefreshPending = true;
    const progress = element("refresh-progress");
    progress.dataset.loading = "true"; progress.textContent = "Refreshing status counts…"; sync();
    try { await refreshCounts(); }
    catch (error) { element("message").textContent = error.message; }
    finally { manualRefreshPending = false; progress.dataset.loading = "false"; progress.textContent = ""; sync(); }
  });
  function updateSelection() { for (const [id, checkbox] of checkboxes) checkbox.checked = selected.has(id); count(); sync(); }
  element("select-page").addEventListener("click", () => run(async () => {
    selected.add(rows.filter(isSelectable).map((person) => person.tmdb_id));
    invalidate(); updateSelection();
  }));
  element("select-all").addEventListener("click", () => run(async () => {
    const query = new URLSearchParams(activeCountQuery);
    query.set("select_all", "1");
    if (maintainer && appliedStatus === "Completed") query.set("status", awaitingReview);
    const data = await api(`${inventoryPath()}?${query}`);
    selected.add(data.ids);
    invalidate(); updateSelection();
  }));
  element("clear").addEventListener("click", () => { selected.clear(); replacements.clear(); invalidate(); updateSelection(); });
  element("claim-selected").addEventListener("click", () => run(() => changeSelected("claim")));
  element("unclaim-selected").addEventListener("click", () => run(() => changeSelected("unclaim")));
  function runWithProgress(action, id, description) {
    return run(async () => {
      const progress = element(id); progress.dataset.loading = "true"; progress.textContent = description;
      try { await action(); } finally { progress.dataset.loading = "false"; progress.textContent = ""; }
    }, description);
  }
  element("review").addEventListener("click", () => runWithProgress(reviewSelected, "review-progress", "Reviewing selected requests…"));
  element("publish-selected").addEventListener("click", () => run(publishSelected, "Planning publication…"));
  element("publish-all").addEventListener("click", () => run(publishAllEligible, "Planning publication…"));
  function openBatchPage(view, requestedPage) {
    return run(() => showPublicationBatches(view, requestedPage), "Loading publication batches…");
  }
  element("publication-batches").addEventListener("click", () => {
    if (!element("batch-progress").hidden) {
      ++batchRequest;
      element("batch-progress").hidden = true;
      sync();
      return;
    }
    return openBatchPage(appliedStatus === "Published" ? "history" : "active", 1);
  });
  element("batch-active").addEventListener("click", () => openBatchPage("active", 1));
  element("batch-history").addEventListener("click", () => openBatchPage("history", 1));
  element("batch-prev").addEventListener("click", () => openBatchPage(batchView, batchPage - 1));
  element("batch-next").addEventListener("click", () => openBatchPage(batchView, batchPage + 1));
  element("review-results").addEventListener("click", () => runWithProgress(reviewSelectedResults, "results-progress", "Loading selected results…"));
  element("results-back").addEventListener("click", () => {
    element("request-list").open = true;
    const control = ["review-results", "select-page", "request-list-title"].map(element).find((item) => !item.disabled);
    focusSection(control);
  });
  element("approve-reviewed").addEventListener("click", () => runWithProgress(approveMarkedResults, "approval-progress", "Approving marked results…"));
  element("mode").addEventListener("change", () => { invalidate(); sync(); });
  function submitForProcessing(progressId) {
    return runWithProgress(async () => {
      try { await submitReviewed(); }
      catch (error) {
        if (!element("review-panel").hidden) {
          element("review-status").textContent = error.name === "AbortError"
            ? "Submission timed out. Retry the reviewed choices to recover the recorded results."
            : `Submission could not complete: ${error.message}. Retry the reviewed choices.`;
          focusSection(element("review-title"));
        }
        throw error;
      }
    }, progressId, "Submitting for processing…");
  }
  element("submit").addEventListener("click", () => submitForProcessing("submit-progress"));
  element("submit-end").addEventListener("click", () => submitForProcessing("submit-end-progress"));
  element("back").addEventListener("click", () => {
    invalidate(); sync();
    focusSection(element("review").disabled ? element("request-list-title") : element("review"));
  });
  window.PeopleProcessing = {
    authorization(value) {
      const verified = value.state === "verified";
      const nextMember = verified && Boolean(value.contributor);
      const nextMaintainer = nextMember && Boolean(value.maintainer);
      const revoked = (verified && (!nextMember || (maintainer && !nextMaintainer))) ||
        ["anonymous", "membership_denied"].includes(value.state);
      membershipState = value.state;
      // An ordinary display-verification refresh suspends controls, but an
      // already authorized server review can finish once membership returns.
      if (revoked || (!nextMember && value.state !== "verifying")) {
        ++generation;
        ++authorizationEpoch;
      }
      if (revoked) {
        opened = false; individual = null; rows = []; pendingOwnership = null; selected.clear(); replacements.clear();
        stages.clear(); sourceModes.clear(); selectedPaths.clear(); galleries.clear(); openGalleries.clear(); openWorkflows.clear(); openRequests.clear(); invalidate();
        element("rows").replaceChildren(); element("review-rows").replaceChildren(); count();
        if (element("image-viewer").open) element("image-viewer").close();
        element("image-full").removeAttribute("src");
      }
      member = nextMember;
      if (verified || revoked) maintainer = nextMaintainer;
      if (value.state !== "verifying") resumeMembershipWaiters();
      scheduleCounts();
      sync();
    },
    individual(person) {
      return run(async () => {
        if (!member || !person.is_owner) throw new Error("Verify membership and ownership before preparing artwork.");
        individual = person; opened = true; selected.clear(); selected.add([person.tmdb_id]); invalidate(); sync(); await load();
        panel.scrollIntoView({ block: "start", behavior: "smooth" });
      });
    },
  };
  sync();
})();
