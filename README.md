# release-gate

Deterministic policy service for `POST /release-gate`.

- `policy.js` — pure rule engine (no HTTP), returns `{decision, violations}`
- `server.js` — thin Express wrapper exposing `POST /release-gate`
- `test.js` — unit tests covering every violation code + clean-pass cases,
  run by `npm test` (this is what CI executes)
- `.github/workflows/release-gate.yml` — the required workflow

## Run locally

```
npm install
npm start        # serves on :3000
npm test         # runs the policy test suite
```

Example request:

```
curl -s -X POST http://localhost:3000/release-gate \
  -H "Content-Type: application/json" \
  -d '{
    "target": "production",
    "event": "push",
    "ref": "refs/heads/main",
    "workflow": {
      "trigger": "push",
      "permissions": {"contents":"read","packages":"write","id-token":"none"},
      "testsPassed": true, "matrixComplete": true, "failFast": false,
      "actions": [{"owner":"actions","name":"checkout","ref":"v4"}],
      "environmentApproval": true
    },
    "image": {
      "multiStage": true, "runsAsRoot": false, "secretMode": "buildkit",
      "criticalVulnerabilities": 0, "digestPinned": true
    }
  }'
# => {"decision":"promote","violations":[]}
```

## Deploy

Any Node host works (Render, Railway, Fly.io, Vercel, etc.):

1. Push this repo to a **public** GitHub repository.
2. Deploy with start command `npm start` (or `node server.js`). Make sure
   `POST /release-gate` is reachable at your public URL, e.g.
   `https://your-service.onrender.com/release-gate`.
3. Push to `main` at least once so the `TDS GA7 Release Gate` workflow runs
   and goes green — it installs deps, runs `npm test`, then runs the
   required identity step.

## Submission

Submit the **service endpoint URL** and the **workflow page URL** (not a
run URL) as JSON, e.g.:

```json
{
  "service_url": "https://your-service.onrender.com/release-gate",
  "workflow_url": "https://github.com/<you>/<repo>/actions/workflows/release-gate.yml"
}
```
