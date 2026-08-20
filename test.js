'use strict';

const assert = require('assert');
const { evaluate } = require('./policy');

let passed = 0;
let failed = 0;

function test(name, fn) {
  try {
    fn();
    passed += 1;
    console.log(`ok   - ${name}`);
  } catch (err) {
    failed += 1;
    console.error(`FAIL - ${name}`);
    console.error(`       ${err.message}`);
  }
}

function samePayload(overrides = {}) {
  const base = {
    target: 'preview',
    event: 'pull_request',
    ref: 'refs/heads/feature/foo',
    workflow: {
      trigger: 'pull_request',
      permissions: { contents: 'read', packages: 'write', 'id-token': 'none' },
      testsPassed: true,
      matrixComplete: true,
      failFast: false,
      actions: [
        { owner: 'actions', name: 'checkout', ref: 'v4' },
        {
          owner: 'someorg',
          name: 'cool-action',
          ref: 'a1b2c3d4e5f60718293a4b5c6d7e8f9012345678',
        },
      ],
    },
    image: {
      multiStage: true,
      runsAsRoot: false,
      secretMode: 'none',
      criticalVulnerabilities: 0,
      digestPinned: true,
    },
  };
  return { ...base, ...overrides, workflow: { ...base.workflow, ...(overrides.workflow || {}) }, image: { ...base.image, ...(overrides.image || {}) } };
}

test('clean preview payload promotes with no violations', () => {
  const result = evaluate(samePayload());
  assert.strictEqual(result.decision, 'promote');
  assert.deepStrictEqual(result.violations, []);
});

test('clean production payload promotes with no violations', () => {
  const payload = samePayload({
    target: 'production',
    event: 'push',
    ref: 'refs/heads/main',
    workflow: { environmentApproval: true },
  });
  const result = evaluate(payload);
  assert.strictEqual(result.decision, 'promote');
  assert.deepStrictEqual(result.violations, []);
});

test('extra permission scope -> EXCESS_PERMISSION', () => {
  const payload = samePayload({
    workflow: {
      permissions: {
        contents: 'read',
        packages: 'write',
        'id-token': 'none',
        actions: 'read',
      },
    },
  });
  const result = evaluate(payload);
  assert.ok(result.violations.includes('EXCESS_PERMISSION'));
});

test('wrong permission value -> EXCESS_PERMISSION', () => {
  const payload = samePayload({
    workflow: {
      permissions: { contents: 'write', packages: 'write', 'id-token': 'none' },
    },
  });
  const result = evaluate(payload);
  assert.ok(result.violations.includes('EXCESS_PERMISSION'));
});

test('pull_request_target -> UNSAFE_PR_TRIGGER', () => {
  const payload = samePayload({ workflow: { trigger: 'pull_request_target' } });
  const result = evaluate(payload);
  assert.ok(result.violations.includes('UNSAFE_PR_TRIGGER'));
});

test('failing tests -> TESTS_INCOMPLETE', () => {
  const payload = samePayload({ workflow: { testsPassed: false } });
  const result = evaluate(payload);
  assert.ok(result.violations.includes('TESTS_INCOMPLETE'));
});

test('incomplete matrix -> TESTS_INCOMPLETE', () => {
  const payload = samePayload({ workflow: { matrixComplete: false } });
  const result = evaluate(payload);
  assert.ok(result.violations.includes('TESTS_INCOMPLETE'));
});

test('failFast true -> TESTS_INCOMPLETE', () => {
  const payload = samePayload({ workflow: { failFast: true } });
  const result = evaluate(payload);
  assert.ok(result.violations.includes('TESTS_INCOMPLETE'));
});

test('third-party action pinned to tag -> MUTABLE_ACTION', () => {
  const payload = samePayload({
    workflow: {
      actions: [
        { owner: 'actions', name: 'checkout', ref: 'v4' },
        { owner: 'someorg', name: 'cool-action', ref: 'v1.2.3' },
      ],
    },
  });
  const result = evaluate(payload);
  assert.ok(result.violations.includes('MUTABLE_ACTION'));
});

test('third-party action with short/invalid sha -> MUTABLE_ACTION', () => {
  const payload = samePayload({
    workflow: {
      actions: [{ owner: 'someorg', name: 'cool-action', ref: 'ABCDEF1234' }],
    },
  });
  const result = evaluate(payload);
  assert.ok(result.violations.includes('MUTABLE_ACTION'));
});

test('actions-owned action on a tag is fine', () => {
  const payload = samePayload({
    workflow: {
      actions: [{ owner: 'actions', name: 'setup-node', ref: 'v4' }],
    },
  });
  const result = evaluate(payload);
  assert.ok(!result.violations.includes('MUTABLE_ACTION'));
});

test('single stage image -> SINGLE_STAGE_IMAGE', () => {
  const payload = samePayload({ image: { multiStage: false } });
  const result = evaluate(payload);
  assert.ok(result.violations.includes('SINGLE_STAGE_IMAGE'));
});

test('runs as root -> ROOT_RUNTIME', () => {
  const payload = samePayload({ image: { runsAsRoot: true } });
  const result = evaluate(payload);
  assert.ok(result.violations.includes('ROOT_RUNTIME'));
});

test('secretMode arg -> SECRET_IN_LAYER', () => {
  const payload = samePayload({ image: { secretMode: 'arg' } });
  const result = evaluate(payload);
  assert.ok(result.violations.includes('SECRET_IN_LAYER'));
});

test('secretMode copy -> SECRET_IN_LAYER', () => {
  const payload = samePayload({ image: { secretMode: 'copy' } });
  const result = evaluate(payload);
  assert.ok(result.violations.includes('SECRET_IN_LAYER'));
});

test('secretMode buildkit is fine', () => {
  const payload = samePayload({ image: { secretMode: 'buildkit' } });
  const result = evaluate(payload);
  assert.ok(!result.violations.includes('SECRET_IN_LAYER'));
});

test('critical vulnerabilities present -> CRITICAL_CVE', () => {
  const payload = samePayload({ image: { criticalVulnerabilities: 2 } });
  const result = evaluate(payload);
  assert.ok(result.violations.includes('CRITICAL_CVE'));
});

test('not digest pinned -> UNPINNED_IMAGE', () => {
  const payload = samePayload({ image: { digestPinned: false } });
  const result = evaluate(payload);
  assert.ok(result.violations.includes('UNPINNED_IMAGE'));
});

test('production off main branch -> INVALID_PRODUCTION_REF', () => {
  const payload = samePayload({
    target: 'production',
    event: 'push',
    ref: 'refs/heads/release',
    workflow: { environmentApproval: true },
  });
  const result = evaluate(payload);
  assert.ok(result.violations.includes('INVALID_PRODUCTION_REF'));
});

test('production via pull_request event -> INVALID_PRODUCTION_REF', () => {
  const payload = samePayload({
    target: 'production',
    event: 'pull_request',
    ref: 'refs/heads/main',
    workflow: { environmentApproval: true },
  });
  const result = evaluate(payload);
  assert.ok(result.violations.includes('INVALID_PRODUCTION_REF'));
});

test('production without approval -> APPROVAL_REQUIRED', () => {
  const payload = samePayload({
    target: 'production',
    event: 'push',
    ref: 'refs/heads/main',
    workflow: { environmentApproval: false },
  });
  const result = evaluate(payload);
  assert.ok(result.violations.includes('APPROVAL_REQUIRED'));
});

test('multi-failure payload returns every applicable code', () => {
  const payload = {
    target: 'production',
    event: 'pull_request',
    ref: 'refs/heads/feature/x',
    workflow: {
      trigger: 'pull_request_target',
      permissions: { contents: 'write', packages: 'write', 'id-token': 'write' },
      testsPassed: false,
      matrixComplete: false,
      failFast: true,
      actions: [{ owner: 'someorg', name: 'bad-action', ref: 'main' }],
    },
    image: {
      multiStage: false,
      runsAsRoot: true,
      secretMode: 'copy',
      criticalVulnerabilities: 5,
      digestPinned: false,
    },
  };
  const result = evaluate(payload);
  const expected = [
    'EXCESS_PERMISSION',
    'UNSAFE_PR_TRIGGER',
    'TESTS_INCOMPLETE',
    'MUTABLE_ACTION',
    'SINGLE_STAGE_IMAGE',
    'ROOT_RUNTIME',
    'SECRET_IN_LAYER',
    'CRITICAL_CVE',
    'UNPINNED_IMAGE',
    'INVALID_PRODUCTION_REF',
    'APPROVAL_REQUIRED',
  ];
  expected.forEach((code) => assert.ok(result.violations.includes(code), `missing ${code}`));
  assert.strictEqual(result.decision, 'block');
});

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) {
  process.exit(1);
}
