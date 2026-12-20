# Issue 823 PHP2Shell qualification handoff

## Resume point

- Repository: `f5-sales-demo/origin-server`
- Issue: `#823`
- Draft pull request: `#824`
- Branch: `feature/823-azure-php2shell-fixture`
- Implementation commit: `aebd34fb677636f7e1c467309610063ac4ad04fb`
- Base: `a1bd03009a5d7cf7b061462bf04484d102eb29fc` (`origin/main` when last fetched)
- Status: draft implementation; issue acceptance is not complete

The branch adds an existing-VM fixture installer and a bounded private-request
driver/classifier. It does **not** provision Azure resources, discover or read
the live telemetry APIs, deploy the fixture, send live traffic, or prove a
target-signature event. Keep the pull request in draft until those gaps are
closed or deliberately split into a separately tracked change.

## Implemented surfaces

- `scripts/php2shell_fixture.py`
  - installs a pinned, resource-bounded PHP/Apache container on an existing VM;
  - exposes only `/php2shell-823/` through a managed nginx block;
  - verifies PHP session, Apache module, route, and benign response contracts;
  - records deployment identity and ownership metadata in a mode-0600 receipt;
  - removes only the explicitly labelled container and managed nginx blocks.
- `scripts/php2shell_qualification.py`
  - validates a private recipe against request-count, byte, delay, method,
    header, route, CVE, test-case, and target-signature bounds;
  - refuses redirects and generates a unique request ID for every request;
  - journals only sanitized metadata, body/query lengths, and SHA-256 digests;
  - rejects encoded, traversal, backslash, fragment, and control-character
    paths before any request is sent;
  - classifies supplied configuration and telemetry evidence with the strict
    boundary below.
- Focused tests cover repeatability, ownership, bounded recipes, malformed
  evidence, exact joins, and positive/negative/failure outcomes.

No exploit recipe, credential, customer endpoint, raw request body, or raw WAF
telemetry belongs in Git.

## Qualification boundary

`Yes` is allowed only when all of these are true:

1. Deployment, dedicated route, and policy readback are explicitly verified.
2. A completed client journal has exactly one client/WAF/access-log join on the
   same generated request ID.
3. The WAF event names one of the intended target signatures.
4. The configured and observed actions both equal `block`.
5. The client and access log both record HTTP 403.

`No` is allowed only when items 1-3 above are true, the configured and observed
actions both equal `report`, the request reaches the origin with a 2xx or 3xx
response, and the result includes both a configuration explanation and
nonempty remediation specific to `/php2shell-823/`.

Every other state is `failed` and exits nonzero. A failed state is not a
negative qualification and must not be rewritten as `No`. Iterate by preserving
the failure evidence, changing one understood fixture/request/query assumption,
and rerunning the same gates. If the available evidence cannot reach `Yes` or
`No`, report the qualification as incomplete with the investigated remediation;
do not claim coverage.

## Verified on Ubuntu

Run from `<ubuntu-worktree>` with the user tool directory on `PATH`:

```sh
uv run --with pytest pytest \
  tests/test_php2shell_fixture.py tests/test_php2shell_qualification.py -q
# 32 passed in 0.08s

ruff check \
  scripts/php2shell_fixture.py scripts/php2shell_qualification.py \
  tests/test_php2shell_fixture.py tests/test_php2shell_qualification.py
# All checks passed!

ruff format --check \
  scripts/php2shell_fixture.py scripts/php2shell_qualification.py \
  tests/test_php2shell_fixture.py tests/test_php2shell_qualification.py
# 4 files already formatted
```

The broader Python suite also passes when its existing test-only dependencies
and historical `tests/` import path are declared explicitly:

```sh
PYTHONPATH=tests uv run \
  --with pytest --with pyyaml --with jinja2 pytest -q
# 140 passed, 69 subtests passed in 8.14s
```

The Ubuntu system Python does not have pytest. A temporary `uv` environment
with pytest alone also lacks PyYAML/Jinja2, and a full-suite collection needs
`PYTHONPATH=tests` for one historical unqualified support import. Use the
commands above; these are environment diagnostics, not product test failures.

## Draft PR and CI state

Draft PR `#824` was opened from the branch and implementation commit recorded
above. Its body deliberately uses `Refs #823`, and auto-merge is disabled.

The `Check linked issues` job in workflow run `50666120974` (job
`156339548086`) fails because the repository policy requires a closing issue
reference. This failure is intentional while the live acceptance gaps below
remain open: replacing `Refs #823` with a closing keyword would falsely imply
that merging this implementation completes issue `#823`.

Retain `Refs #823`, keep the PR in draft, and accept that linked-issue check as
an explicit incomplete-acceptance signal until either:

1. live qualification and cleanup satisfy the issue acceptance boundary; or
2. the remaining live work is deliberately split into a separately tracked
   issue and both the original issue and PR accurately document that boundary.

Do not enable auto-merge or rewrite the reference merely to make CI green.

## Acceptance gaps and next iteration

1. Add Azure provisioning and independently verified cleanup. Issue `#823`
   requires the tool to create only task-tagged Azure resources, but the current
   fixture intentionally accepts an existing VM. Record identity, subscription,
   group, tags, owner, and expiry before the first mutation. Prove deletion of
   every task-owned resource after the run.
2. Deploy the isolated origin and read back the VM, nginx route, container
   image digest, PHP settings, Apache modules, and F5 route/policy. Store only a
   sanitized private receipt.
3. Build the private bounded traffic recipe from authoritative CVE and signature
   research. Keep raw trigger material private and preserve CVE, test-case, and
   intended-signature provenance in every recipe entry.
4. Experimentally discover and validate the authorized WAF-event and origin
   access-log API endpoints if their request or response shapes remain unclear.
   Use narrow time windows plus the generated request ID, preserve sanitized
   request/response-shape evidence, and implement an adapter that produces the
   classifier's `waf_events` and `access_events` arrays.
5. Run traffic and classify the exact join. On `failed`, retain the reason,
   inspect configuration and telemetry, refactor the smallest disproven
   assumption, and rerun. Do not retry an unchanged request/query path.
6. Remove the route, fixture, and Azure resources in a failure-safe cleanup
   path; independently verify absence and record the cleanup receipt.
7. Run the repository pre-commit gates, review the complete diff and receipts
   for secrets/raw payloads/endpoints, then update this handoff and the draft PR.

The intended target signatures remain unproven in live traffic:
`200204115`, `200103697`, and `200204113`. A previous correlated block involved
unrelated signature `200004107`; it is not acceptance evidence for this issue.

## Private evidence retention

The existing file below remains outside the repository and must not be
committed:

`<private-evidence-root>/issue-6078/traffic-discovery-20261220.json`

- Owner: the operator for issues `xcsh#6078` and `origin-server#823`.
- Purpose: preserve the minimum prior traffic-discovery evidence needed to
  compare target-signature/API assumptions without repeating an unchanged
  request path.
- Release condition: remove it after issue `#823` has a final sanitized live
  qualification and cleanup receipt, or after the operator records that the
  evidence cannot contribute to the remaining acceptance work.

Do not copy this file into the worktree or pull request. New live receipts and
recipes need the same explicit owner, purpose, restrictive permissions, and
release condition.
