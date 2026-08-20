'use strict';

const SHA_RE = /^[0-9a-f]{40}$/;

const EXPECTED_PERMISSIONS = {
  contents: 'read',
  packages: 'write',
  'id-token': 'none',
};

function checkPermissions(workflow, violations) {
  const perms = (workflow && workflow.permissions) || {};
  const expectedKeys = Object.keys(EXPECTED_PERMISSIONS);
  const actualKeys = Object.keys(perms);

  const hasExtraScope = actualKeys.some((k) => !expectedKeys.includes(k));
  const matchesExactly = expectedKeys.every(
    (k) => perms[k] === EXPECTED_PERMISSIONS[k]
  );

  if (hasExtraScope || !matchesExactly) {
    violations.push('EXCESS_PERMISSION');
  }
}

function checkPrTrigger(workflow, violations) {
  // pull_request_target is unsafe in this context (runs with elevated
  // context/secrets against untrusted PR code) and must never be used.
  if (workflow && workflow.trigger === 'pull_request_target') {
    violations.push('UNSAFE_PR_TRIGGER');
  }
}

function checkTestsAndMatrix(workflow, violations) {
  const testsPassed = workflow && workflow.testsPassed === true;
  const matrixComplete = workflow && workflow.matrixComplete === true;
  const failFastOff = workflow && workflow.failFast === false;

  if (!testsPassed || !matrixComplete || !failFastOff) {
    violations.push('TESTS_INCOMPLETE');
  }
}

function checkActionPinning(workflow, violations) {
  const actions = (workflow && workflow.actions) || [];
  const hasMutableAction = actions.some((action) => {
    if (!action) return true;
    if (action.owner === 'actions') return false; // tags allowed
    return !SHA_RE.test(String(action.ref || ''));
  });

  if (hasMutableAction) {
    violations.push('MUTABLE_ACTION');
  }
}

function checkImage(image, violations) {
  const img = image || {};

  if (img.multiStage !== true) violations.push('SINGLE_STAGE_IMAGE');
  if (img.runsAsRoot !== false) violations.push('ROOT_RUNTIME');
  if (!['none', 'buildkit'].includes(img.secretMode)) {
    violations.push('SECRET_IN_LAYER');
  }
  if (img.criticalVulnerabilities !== 0) violations.push('CRITICAL_CVE');
  if (img.digestPinned !== true) violations.push('UNPINNED_IMAGE');
}

function checkProduction(target, event, ref, workflow, violations) {
  if (target !== 'production') return;

  if (!(event === 'push' && ref === 'refs/heads/main')) {
    violations.push('INVALID_PRODUCTION_REF');
  }
  if (!(workflow && workflow.environmentApproval === true)) {
    violations.push('APPROVAL_REQUIRED');
  }
}

/**
 * Deterministically evaluate a release-gate request payload.
 * @param {object} payload
 * @returns {{decision: 'promote'|'block', violations: string[]}}
 */
function evaluate(payload) {
  const body = payload || {};
  const { target, event, ref, workflow, image } = body;
  const violations = [];

  checkPermissions(workflow, violations);
  checkPrTrigger(workflow, violations);
  checkTestsAndMatrix(workflow, violations);
  checkActionPinning(workflow, violations);
  checkImage(image, violations);
  checkProduction(target, event, ref, workflow, violations);

  return {
    decision: violations.length === 0 ? 'promote' : 'block',
    violations,
  };
}

module.exports = { evaluate };
