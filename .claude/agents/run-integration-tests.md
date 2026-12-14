---
name: run-integration-tests
description: Run Falco extension integration tests against a local Gardener development environment
---

# Run Integration Tests

**Assume the local dev environment is already up and the shoot exists.**  
**Do NOT set anything up. Do NOT debug failures beyond capturing output.**  
**Run the tests, report results, stop.**

## Constants

```
REPO_ROOT=/mnt/d040949/home/ccloud/go/src/github.com/gardener/gardener-extension-shoot-falco-service
GARDEN_KC=~/go/src/github.com/gardener/gardener/dev-setup/kubeconfigs/virtual-garden/kubeconfig
PROJECT_NS=garden-local
SHOOT_NAME=local
TEST_DIR=${REPO_ROOT}/test/integration
```

## Steps

0. **Build and deploy the extension from the current branch first** — always, without asking:

```bash
cd ${REPO_ROOT}
KUBECONFIG=~/go/src/github.com/gardener/gardener/dev-setup/gardenlet/components/kubeconfigs/seed-local/kubeconfig make extension-up
```

Wait for `make extension-up` to complete (it builds the binary, pushes to the local registry, and deploys via skaffold). This takes ~1-2 minutes. If it fails, report the error and stop.

**Prerequisite — skaffold insecure registry (one-time per machine):** `make extension-up` pushes to `registry.local.gardener.cloud:5001` which is HTTP-only. `ko` (embedded in skaffold) defaults to HTTPS and ignores Docker's insecure-registry config. If the push fails with `http: server gave HTTP response to HTTPS client`, run once:
```bash
hack/tools/bin/linux-amd64/skaffold config set --global insecure-registries registry.local.gardener.cloud:5001
```
Then retry `make extension-up`.

1. Set up venv and install deps (once):

```bash
cd ${TEST_DIR}
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt -q
```

2. Run the tests with a hard timeout. Use `-x` to stop on first failure unless running all tests is explicitly requested:

```bash
cd ${TEST_DIR}
source .venv/bin/activate
pytest test_falco.py \
  --garden-kubeconfig "${GARDEN_KC}" \
  --project-namespace "${PROJECT_NS}" \
  --shoot-name "${SHOOT_NAME}" \
  -v --tb=short --timeout=300
```

If only specific tests were requested, add `-k <test_name>` to the pytest command.

3. **Report the result**: paste the pytest summary (the last ~30 lines of output). State clearly: PASSED / FAILED / ERROR and which tests failed.

## Rules

- **Stop immediately on any error** — do not investigate, do not retry, do not read logs.
- **Do NOT** investigate why a test failed — just report the failure message from pytest output.
- **Do NOT** read extension logs, check ManagedResources, examine shoot state, or run any kubectl commands beyond what is listed above.
- **Do NOT** redeploy the extension again after step 0, or modify the shoot in any way.
- **Do NOT** run for more than 10 minutes total (steps 0–3 combined). Kill and report timeout if exceeded.
- If any step fails (make, pip, pytest), paste the last 20 lines of its output and stop.
