#!/usr/bin/env python3
"""
k8s-native replacement for `kubectl wait --for=condition=complete job/<name>`.

V3b (2026-10): dropped the registry.k8s.io/kubectl image from this chart
entirely (23 HIGH fixable CVEs, EOL-ish base) — kubectl was only ever used
here to poll one named Job's status from the frontend Deployment's
initContainer (the k8s-native replacement for docker-compose.yml's
`depends_on: zitadel-setup: condition: service_completed_successfully`).
That's a single GET-in-a-loop against the Kubernetes API, which stdlib
`urllib` can do directly with the in-cluster ServiceAccount token/CA — no
kubectl binary needed. Runs on the same Python image as zitadel-setup.py
(zitadel.setup.image, python:3.13-slim — see values.yaml for why a
distroless base was evaluated and rejected), so this adds zero new images
to the chart's air-gapped image list.

Required env (set by the frontend Deployment's initContainer):
  NAMESPACE (via fieldRef), JOB_NAME
Optional:
  WAIT_TIMEOUT_SECONDS (default 600, matches the old `--timeout=600s`)
"""

import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.request

NAMESPACE_FILE = "/var/run/secrets/kubernetes.io/serviceaccount/namespace"
TOKEN_FILE = "/var/run/secrets/kubernetes.io/serviceaccount/token"
CA_FILE = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
K8S_API = "https://kubernetes.default.svc"


def log(msg: str) -> None:
    print(f"[wait-for-job] {msg}", flush=True)


def _namespace() -> str:
    env_ns = os.environ.get("NAMESPACE", "")
    if env_ns:
        return env_ns
    with open(NAMESPACE_FILE, encoding="utf-8") as f:
        return f.read().strip()


def _get_job(namespace: str, name: str) -> dict:
    with open(TOKEN_FILE, encoding="utf-8") as f:
        token = f.read().strip()
    ctx = ssl.create_default_context(cafile=CA_FILE)
    url = f"{K8S_API}/apis/batch/v1/namespaces/{namespace}/jobs/{name}"
    req = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}"})
    with urllib.request.urlopen(req, timeout=15, context=ctx) as resp:
        return json.loads(resp.read())


def main() -> None:
    job_name = os.environ["JOB_NAME"]
    timeout_s = int(os.environ.get("WAIT_TIMEOUT_SECONDS", "600"))
    namespace = _namespace()

    log(f"Waiting for job/{job_name} in namespace {namespace} (up to {timeout_s}s)...")
    deadline = time.time() + timeout_s
    attempt = 0
    while time.time() < deadline:
        attempt += 1
        try:
            job = _get_job(namespace, job_name)
        except urllib.error.HTTPError as e:
            if e.code == 404:
                log(f"job/{job_name} not found yet (attempt {attempt}) — waiting")
            else:
                log(f"Warning: Kubernetes API error {e.code} (attempt {attempt}): {e.read().decode(errors='replace')[:200]}")
            time.sleep(3)
            continue
        except Exception as e:
            log(f"Warning: request failed (attempt {attempt}): {e}")
            time.sleep(3)
            continue

        conditions = job.get("status", {}).get("conditions", []) or []
        for cond in conditions:
            if cond.get("type") == "Complete" and cond.get("status") == "True":
                log(f"job/{job_name} is Complete")
                return
            if cond.get("type") == "Failed" and cond.get("status") == "True":
                log(f"ERROR: job/{job_name} has Failed: {cond.get('message', '')}")
                sys.exit(1)

        if attempt % 10 == 0:
            succeeded = job.get("status", {}).get("succeeded", 0)
            active = job.get("status", {}).get("active", 0)
            log(f"Still waiting... (attempt {attempt}, succeeded={succeeded}, active={active})")
        time.sleep(3)

    log(f"ERROR: job/{job_name} did not reach Complete within {timeout_s}s")
    sys.exit(1)


if __name__ == "__main__":
    main()
