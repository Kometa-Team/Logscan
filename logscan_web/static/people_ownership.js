/* Ownership verification has its own lifetime; poster polling cannot reset it. */
/* global renderPeoplePage, updatePeopleAuthorization, loadPeoplePage */
(() => {
  let page;
  let signature = null;
  let receipt = new Map();
  let authorization = { state: "verifying", message: "Verifying Discord membership for People ownership…" };
  let controller;
  let timer;
  let version = 0;
  let stopped = false;
  let verifiedUntil = 0;
  let cooldownUntil = 0;
  let inFlight = false;
  let pending = false;
  let activeSignature = null;

  function cooldown(state) {
    const seconds = Math.max(1, Math.min(86400, Number(state.retry_after) || 30));
    cooldownUntil = Math.max(cooldownUntil, Date.now() + seconds * 1000);
    clearTimeout(timer);
    timer = setTimeout(verify, Math.max(1, cooldownUntil - Date.now()));
  }

  function render() {
    if (stopped) return;
    updatePeopleAuthorization(authorization);
    window.PeopleProcessing?.authorization(authorization);
    if (!page) {
      if (authorization.state === "verified") loadPeoplePage();
      return;
    }
    const verified = authorization.state === "verified";
    const privateFilter = page.ownership_filter && page.ownership_filter !== "all";
    renderPeoplePage({ ...page,
      people: privateFilter && !verified ? [] : page.people.map((person) => ({ ...person, ...(verified ? receipt.get(person.tmdb_id) || {} : {}) })),
      authorization,
      actions_enabled: authorization.state === "verified" && authorization.maintainer && !page.loading?.refreshing,
    });
  }

  async function verify() {
    if (stopped) return;
    if (Date.now() < cooldownUntil) {
      clearTimeout(timer); timer = setTimeout(verify, cooldownUntil - Date.now()); return;
    }
    if (inFlight) { if (activeSignature !== signature) pending = true; return; }
    inFlight = true;
    pending = false;
    const requestedSignature = signature;
    activeSignature = requestedSignature;
    clearTimeout(timer);
    controller?.abort();
    const current = ++version;
    const started = Date.now();
    const activeController = new AbortController();
    controller = activeController;
    const timeout = setTimeout(() => activeController.abort(), 35000);
    authorization = { state: "verifying", message: "Verifying Discord membership for People ownership…" };
    render();
    try {
      const response = await fetch(`/api/people/ownership?${new URLSearchParams({ ids: signature || "" })}`, { cache: "no-store", signal: activeController.signal });
      const data = await response.json();
      if (current !== version || stopped) return;
      if (!response.ok || !data.authorization) throw new Error("verification_failed");
      authorization = data.authorization;
      if (authorization.state === "verified") {
        if (requestedSignature !== signature) { pending = true; return; }
        receipt = new Map(data.people.map((person) => [person.tmdb_id, person]));
        // Subtract the entire round trip. A cached server result must never
        // gain another 60 seconds simply because a browser received it later.
        const lifetime = Math.max(0, Math.min(60000, (Number(authorization.valid_for_seconds) || 0) * 1000) - (Date.now() - started));
        verifiedUntil = Date.now() + lifetime;
        if (!lifetime) authorization = { state: "verifying", message: "Refreshing expired ownership verification…" };
        timer = setTimeout(verify, lifetime || 1000);
      } else {
        receipt.clear();
        if (authorization.state === "rate_limited") cooldown(authorization);
        if (authorization.state === "service_unavailable") timer = setTimeout(verify, 10000);
      }
    } catch {
      if (current !== version || stopped) return;
      authorization = { state: "service_unavailable", message: "Discord verification could not finish. Retry verification; poster checks continue independently." };
      timer = setTimeout(verify, 10000);
    } finally {
      clearTimeout(timeout);
      inFlight = false;
      if (current === version) {
        render();
        if (pending && authorization.state === "verified") { pending = false; verify(); }
      } else if (pending && !stopped) {
        pending = false; verify();
      }
    }
  }

  document.querySelector("#people-verify-retry").addEventListener("click", verify);
  window.addEventListener("pagehide", () => { stopped = true; ++version; controller?.abort(); clearTimeout(timer); });
  window.addEventListener("pageshow", (event) => { if (event.persisted) { stopped = false; verify(); } });
  window.PeopleOwnership = {
    show(data) {
      page = data;
      const ids = [...new Set(data.people.map((person) => person.tmdb_id).filter(Boolean))].sort((a, b) => a - b).join(",");
      const expired = authorization.state === "verified" && Date.now() >= verifiedUntil;
      if (expired) authorization = { state: "verifying", message: "Refreshing expired ownership verification…" };
      render();
      if (ids !== signature || expired) { signature = ids; verify(); }
    },
    failure(state) { if (state) {
      authorization = state;
      if (state.state === "rate_limited") { ++version; controller?.abort(); cooldown(state); }
      if (!["verified", "service_unavailable", "verifying"].includes(state.state)) receipt.clear();
      render();
    } },
    retry: verify,
  };
})();
