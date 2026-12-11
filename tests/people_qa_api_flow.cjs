const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const vm = require("node:vm");
const { randomUUID } = require("node:crypto");

const source = readFileSync("logscan_web/static/people_processing.js", "utf8");
const testSource = readFileSync("tests/test_people_processing_ui.cjs", "utf8");
const harnessSource = testSource.slice(testSource.indexOf("function harness("), testSource.indexOf('test("bulk ownership'));
const config = JSON.parse(readFileSync(0, "utf8"));

// Reuse the lightweight DOM harness while routing every request to the real API.
new Function("assert", "vm", "randomUUID", "source", "config", `${harnessSource}
(async () => {
  const h = harness(async (path, options = {}) => {
    const response = await fetch(config.origin + path, { ...options, headers: { ...(options.headers || {}), Cookie: config.cookie } });
    const body = await response.json();
    if (!response.ok && !body.error) throw new Error('Unexpected HTTP ' + response.status);
    return body;
  });
  h.context.document.querySelector('#poster-search').dataset.csrf = 'fixture-csrf';
  h.get('query').value = '27589';
  h.ui.authorization(verified); await h.click('open');
  const card = h.get('rows').children[0];
  assert.ok(card);
  await all(card).find((item) => item.textContent === 'Reload TMDb photographs').events.click();
  await all(card).find((item) => item.textContent === 'Choose photo 1').events.click();
  const action = all(card).find((item) => item.textContent === 'Process with head-chop exception');
  assert.equal(action.disabled, true);
  assert.ok(all(card).some((item) => item.textContent.includes('does not match an eligible evaluated photo')));
  await all(card).find((item) => item.textContent === 'Select saved evaluated photo 1').events.click();
  assert.equal(action.disabled, false);
  await action.events.click();
  const request = h.calls.find((item) => item.path.endsWith('/head-chop-override'));
  assert.ok(request);
  console.log(JSON.stringify(JSON.parse(request.options.body)));
})().catch((error) => { console.error(error); process.exitCode = 1; });`)(assert, vm, randomUUID, source, config);
