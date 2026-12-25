# Source-free runner admission canary

This workflow distinguishes runner-admission failures from test failures
across AttoXP private repositories. It has no checkout, dependency install,
external network requests, private source, vendor snapshots or compiler
artifacts. Real GitHub Actions steps must execute, and a deliberately
failing negative control must be detected.

A job with steps=[] or steps=null is NOT evidence of executed tests.
For admission failures, the administrator should inspect GitHub Actions
job annotations, organization Actions permissions, plan/spending/billing,
runner pools, and workflow policy. Do not bypass source authorization by
mirroring private compiler code into a different organization.

This canary proves only runner admission. It does not prove a source Git
tree, official AttoLang compiler guest, native UI behavior or security.
Rerun exact PR heads on authorized runners and obtain independent reviews.

## Exact incident: 7 November 2026

[Workflow run 42321415667](https://github.com/atto-xp/.github/actions/runs/42321415667)
for PR #3, head `a8e976a35ec41f2845334a972af64d9f64d1556b`,
attempt 3, job `128468051036`, reported
`conclusion=failure`, `runner_id=0`, `runner_name=""`,
and `steps=[]`. Its single check annotation is visible as a count in the
GitHub API, but the connector cannot fetch its text. **No command from this
workflow executed.** The same signature appears on post-merge Runtime,
Conformance, Build, ABI and UI workflows. Never label these as failing tests,
even if the workflow itself displays "failure".

By contrast, previously successful conformance run 42313482618 job
128220345025 had a nonzero runner ID and ten executed steps; that historical
host-only execution is not an exact-tree substitute for newer merged heads.

## Administrator recovery and acceptance

1. In GitHub's job UI, inspect the actual admission/check annotation for the
   blocked job. Confirm whether organization Actions policy, hosted runner
   availability, account billing/spending or a workflow access restriction
   prevented the job from starting. The underlying cause is not yet verified.
2. Correct the confirmed environment/administration setting. Do **not**
   rewrite native runtime code to "fix" a zero-step job or mirror private
   compiler sources across organizations.
3. Rerun **this source-free** PR canary first and require a positive GitHub
   API `runner_id`, nonempty `runner_name`, successful executed steps,
   and the `ATTOXP_SOURCE_FREE_NEGATIVE_CONTROL_CAUGHT` log witness.
4. Rerun each current merged `main` tree, binding its commit and tree, job,
   attempt and successful executed steps. Keep host tests, simulator runs,
   compiler-backed guests and physical devices as separate evidence classes.
5. The canary also triggers on `push` to `main` once independently
   reviewed and merged. It uses `permissions: {}`, no GitHub token
   privilege, checkout, external code, or private source movement.

Do not promote a PR solely because this canary passes: it only establishes
runner admission.
