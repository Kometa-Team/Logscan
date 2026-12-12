const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const vm = require("node:vm");
const { randomUUID } = require("node:crypto");

const source = readFileSync("logscan_web/static/people_processing.js", "utf8");
const testSource = readFileSync("tests/test_people_processing_ui.cjs", "utf8");
const harnessSource = testSource.slice(testSource.indexOf("function harness("), testSource.indexOf('test("bulk ownership'));
const config = JSON.parse(readFileSync(0, "utf8"));

new Function("assert", "vm", "randomUUID", "source", "config", `${harnessSource}
(async () => {
  const h = harness(async (path, options = {}) => {
    const response = await fetch(config.origin + path, { ...options, headers: { ...(options.headers || {}), Cookie: config.cookie } });
    const body = await response.json();
    if (!response.ok && !body.error) throw new Error('Unexpected HTTP ' + response.status);
    return body;
  });
  h.context.document.querySelector('#poster-search').dataset.csrf = 'fixture-csrf';
  h.ui.authorization({ state: 'verified', contributor: true, maintainer: false });
  await h.ui.individual({ tmdb_id: 777, name: 'Verified Person', is_owner: true });
  const card = h.get('rows').children[0];
  await all(card).find((item) => item.textContent === 'Reload TMDb photographs').events.click();
  await all(card).find((item) => item.textContent === 'Choose photo 1').events.click();
  const staged = h.calls.find((item) => item.path.endsWith('/processing/source'));
  assert.ok(staged);
  await h.click('review');
  const reviewCard = h.get('review-rows').children[0];
  const retry = all(reviewCard).find((item) => item.textContent === 'Retry artwork verification');
  assert.ok(retry);
  assert.ok(all(reviewCard).some((item) => item.textContent.includes('temporarily unavailable or incomplete')));
  await fetch(config.origin + '/__test__/artwork-ready', { method: 'POST' });
  await retry.events.click();
  assert.ok(all(h.get('review-rows')).some((item) => item.alt === 'Selected source for Verified Person'));
  const reviews = h.calls.filter((item) => item.path.endsWith('/processing/review'));
  assert.equal(JSON.parse(reviews[0].options.body).stages['777'], JSON.parse(reviews[1].options.body).stages['777']);
  await h.click('submit');
  assert.ok(h.calls.some((item) => item.path.endsWith('/processing/submit')));
  console.log('queued');
})().catch((error) => { console.error(error); process.exitCode = 1; });`)(assert, vm, randomUUID, source, config);
