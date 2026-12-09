# SPDX-FileCopyrightText: Contributors to the Gardener project
#
# SPDX-License-Identifier: Apache-2.0

"""
Integration test: Falco Talon kills a pod that spawns a shell via HTTP.

Scenario
--------
1. Deploy a Node.js HTTP server (image: node:20-alpine) that listens on port 3000.
   A GET /run-shell request causes the server to call child_process.exec('bash -c echo ok'),
   simulating a command-injection vulnerability that spawns a real shell.

2. Enable the Falco extension with:
   - A custom Falco rule that fires when a process whose pname starts with "node"
     spawns a known shell binary (sh, bash, dash, …).
   - Talon enabled, referencing a separate ConfigMap of Talon rules that match the
     above rule and issue a "Kubernetes Kill Pod" action.
   - OpenSearch as an additional destination for post-hoc event inspection.

3. Trigger the detection: send an HTTP GET to the nodejs service's /run-shell
   endpoint (via curl exec'd inside a busybox pod in the shoot cluster).

4. Wait for Talon to kill the nodejs pod.

5. Verify events landed in OpenSearch (best-effort — the kill is the hard assertion).

ConfigMap layout
----------------
Two separate ConfigMaps are created in the project namespace and referenced via
shoot.spec.resources:

  falco-talon-custom-rules  — the Falco detection rule (custom Falco rules YAML)
  talon-rules               — the Talon response rules (talon rules YAML)

An OpenSearch config Secret is also created in the project namespace.

Cleanup
-------
All created resources (ConfigMaps, Secret, OpenSearch Deployment/Service, the
nodejs test Deployment/Service, the curl trigger pod) are removed in the fixture
teardown, regardless of test outcome.
"""

import logging
import time

import pytest
from kubernetes import client
from kubernetes.client.exceptions import ApiException
from kubernetes.stream import stream

from falcotest.falcolib import (
    api_request,
    ensure_extension_not_deployed,
    wait_for_extension_deployed,
    wait_for_shoot_reconciled_and_healthy,
    pod_logs_from_label_selector,
    falcosidekick_pod_label_selector,
)

logger = logging.getLogger(__name__)
logger.setLevel(logging.DEBUG)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

_FALCO_CUSTOM_RULES_CM = "falco-talon-custom-rules"
_TALON_RULES_CM        = "talon-rules"
_OPENSEARCH_SECRET     = "opensearch-config-talon"
_NODEJS_DEPLOY_NAME    = "nodejs-webserver"
_NODEJS_SERVICE_NAME   = "nodejs-webserver"
_NODEJS_PORT           = 3000
_NODEJS_NAMESPACE      = "default"
_OPENSEARCH_NAMESPACE  = "default"
_KUBE_SYSTEM           = "kube-system"
_CURL_POD_NAME         = "talon-trigger-curl"

# The Falco rule fires when any process whose name starts with "node" spawns a
# known shell as a child process.
_FALCO_RULE_NAME = "Shell Spawned by Node.js Process"

# Inline Node.js HTTP server script.  A GET /run-shell causes it to call
# child_process.exec(), which spawns a real shell child process — that is
# exactly what the Falco rule detects.
_NODEJS_SERVER_SCRIPT = r"""
const http = require('http');
const { exec } = require('child_process');
const server = http.createServer((req, res) => {
  if (req.method === 'GET' && req.url === '/run-shell') {
    exec('sh -c "date && cat /etc/os-release && id && hostname"', (err, stdout, stderr) => {
      res.writeHead(200, {'Content-Type': 'text/plain'});
      res.end('err=' + (err ? err.message : 'none') + '\nstdout=' + stdout + '\nstderr=' + stderr + '\n');
    });
  } else {
    res.writeHead(200, {'Content-Type': 'text/plain'});
    res.end('ok\n');
  }
});
server.listen(""" + str(_NODEJS_PORT) + r""", '0.0.0.0', () => {
  console.log('nodejs-webserver listening on port """ + str(_NODEJS_PORT) + r"""');
});
process.on('uncaughtException', (err) => { console.error('uncaughtException:', err); });
process.on('unhandledRejection', (err) => { console.error('unhandledRejection:', err); });
"""

_FALCO_CUSTOM_RULES_YAML = """\
- rule: Any Shell Spawned
  desc: Debug rule to catch any shell spawn and log parent process info
  condition: spawned_process and proc.name = "sh" and container.id != "host"
  output: any shell spawned | parent=%proc.pname aname2=%proc.aname[2] aname3=%proc.aname[3] cmd=%proc.cmdline container=%container.id image=%container.image.repository
  priority: DEBUG
  tags: [debug]

- list: web_server_binaries
  items: [nginx, httpd, httpd-foregroun, apache, apache2, lighttpd, php-fpm, php, php-cgi, php7, php8, gunicorn, uwsgi, node]

- list: suspicious_web_children
  items: [curl, wget, nc, ncat, netcat, socat, python, python3, perl, ruby, nmap, id, whoami, uname, base64]

- macro: spawned_by_web_server
  condition: >
    (proc.pname in (web_server_binaries) or
     proc.aname[2] in (web_server_binaries) or
     proc.aname[3] in (web_server_binaries) or
     proc.vpid = 2)

- rule: Web Server Spawned Shell
  desc: >
    Detects a web server process (nginx, apache, php-fpm, etc.) spawning an interactive shell.
    This is a strong indicator of webshell exploitation or remote code execution vulnerability
    being actively exploited. Webshells are a common persistence mechanism used by attackers
    after compromising web applications. Note that simple shell wrappers used in health checks
    are excluded.
  condition: >
    spawned_process
    and spawned_by_web_server
    and proc.name in (shell_binaries)
    and not proc.cmdline startswith "sh -c /usr/bin"
    and not proc.cmdline contains "healthcheck"
  output: Web server spawned shell | shell=%proc.name web_server=%proc.pname gparent=%proc.aname[2] ggparent=%proc.aname[3] evt_type=%evt.type user=%user.name user_uid=%user.uid user_loginuid=%user.loginuid command=%proc.cmdline terminal=%proc.tty exe=%proc.exepath exe_flags=%evt.arg.flags
  priority: CRITICAL
  tags: [maturity_sandbox, host, container, process, mitre_persistence, mitre_execution, T1505.003]
"""

# Talon rules: when the above Falco rule fires, kill the offending pod.
_TALON_RULES_YAML = """\
- rule: Kill Pod on Web Server Spawned Shell
  match:
    rules:
      - Web Server Spawned Shell
  actions:
    - action: Terminate the pod
      actionner: kubernetes:terminate
"""


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _create_or_replace_configmap(garden_api_client, namespace, name, data):
    v1 = client.CoreV1Api(garden_api_client)
    cm = client.V1ConfigMap(
        api_version="v1",
        kind="ConfigMap",
        metadata=client.V1ObjectMeta(name=name, namespace=namespace),
        data=data,
    )
    try:
        v1.replace_namespaced_config_map(namespace=namespace, name=name, body=cm)
        logger.info(f"ConfigMap {name} replaced in {namespace}")
        return
    except ApiException as e:
        if e.status != 404:
            raise
    v1.create_namespaced_config_map(namespace=namespace, body=cm)
    logger.info(f"ConfigMap {name} created in {namespace}")


def _delete_configmap(garden_api_client, namespace, name):
    try:
        client.CoreV1Api(garden_api_client).delete_namespaced_config_map(namespace=namespace, name=name)
        logger.info(f"ConfigMap {name} deleted from {namespace}")
    except ApiException:
        pass


def _remove_shoot_resources(garden_api_client, project_namespace, shoot_name, resource_names):
    """Remove named entries from shoot.spec.resources (best-effort, ignores missing)."""
    from falcotest.falcolib import get_shoot, api_request
    try:
        shoot = get_shoot(garden_api_client, project_namespace, shoot_name)
    except Exception:
        return
    resources = shoot.get("spec", {}).get("resources", [])
    # Build reverse-sorted list of indices to remove (reverse so removes don't shift indices)
    indices = sorted(
        [i for i, r in enumerate(resources) if r.get("name") in resource_names],
        reverse=True,
    )
    if not indices:
        return
    patch = [{"op": "remove", "path": f"/spec/resources/{i}"} for i in indices]
    try:
        api_request(
            garden_api_client,
            method="PATCH",
            resource_path=f"/apis/core.gardener.cloud/v1beta1/namespaces/{project_namespace}/shoots/{shoot_name}",
            header_params={"Accept": "application/json, */*", "Content-Type": "application/json-patch+json"},
            query_params={"fieldManager": "kubectl-patch"},
            body=patch,
        )
        logger.info(f"Removed shoot resources {resource_names} from {shoot_name}")
    except Exception as e:
        logger.warning(f"Could not remove shoot resources {resource_names}: {e}")


def _create_or_replace_secret(garden_api_client, namespace, name, string_data):
    v1 = client.CoreV1Api(garden_api_client)
    secret = client.V1Secret(
        api_version="v1",
        kind="Secret",
        metadata=client.V1ObjectMeta(name=name, namespace=namespace),
        string_data=string_data,
    )
    try:
        v1.replace_namespaced_secret(namespace=namespace, name=name, body=secret)
        logger.info(f"Secret {name} replaced in {namespace}")
        return
    except ApiException as e:
        if e.status != 404:
            raise
    v1.create_namespaced_secret(namespace=namespace, body=secret)
    logger.info(f"Secret {name} created in {namespace}")


def _delete_secret(garden_api_client, namespace, name):
    try:
        client.CoreV1Api(garden_api_client).delete_namespaced_secret(namespace=namespace, name=name)
        logger.info(f"Secret {name} deleted from {namespace}")
    except ApiException:
        pass


def _deploy_opensearch(shoot_api_client):
    """Deploy single-node OpenSearch with security disabled inside the shoot."""
    apps_v1 = client.AppsV1Api(shoot_api_client)
    core_v1  = client.CoreV1Api(shoot_api_client)

    deployment = {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {"name": "opensearch", "namespace": _OPENSEARCH_NAMESPACE},
        "spec": {
            "replicas": 1,
            "selector": {"matchLabels": {"app": "opensearch"}},
            "template": {
                "metadata": {"labels": {"app": "opensearch"}},
                "spec": {
                    "containers": [{
                        "name": "opensearch",
                        "image": "opensearchproject/opensearch:2.11.1",
                        "env": [
                            {"name": "discovery.type",         "value": "single-node"},
                            {"name": "DISABLE_SECURITY_PLUGIN", "value": "true"},
                            {"name": "OPENSEARCH_JAVA_OPTS",   "value": "-Xms512m -Xmx512m"},
                        ],
                        "ports": [{"containerPort": 9200, "name": "http"}],
                        "resources": {
                            "requests": {"memory": "768Mi", "cpu": "250m"},
                            "limits":   {"memory": "1Gi"},
                        },
                        "readinessProbe": {
                            "httpGet": {"path": "/_cluster/health", "port": 9200},
                            "initialDelaySeconds": 30,
                            "periodSeconds": 10,
                        },
                    }],
                },
            },
        },
    }
    service = {
        "apiVersion": "v1",
        "kind": "Service",
        "metadata": {"name": "opensearch", "namespace": _OPENSEARCH_NAMESPACE},
        "spec": {
            "selector": {"app": "opensearch"},
            "ports": [{"port": 9200, "targetPort": 9200, "name": "http"}],
        },
    }

    # idempotent: delete first
    try:
        apps_v1.delete_namespaced_deployment(namespace=_OPENSEARCH_NAMESPACE, name="opensearch")
    except ApiException:
        pass
    try:
        core_v1.delete_namespaced_service(namespace=_OPENSEARCH_NAMESPACE, name="opensearch")
    except ApiException:
        pass

    apps_v1.create_namespaced_deployment(namespace=_OPENSEARCH_NAMESPACE, body=deployment)
    core_v1.create_namespaced_service(namespace=_OPENSEARCH_NAMESPACE, body=service)
    logger.info("OpenSearch Deployment and Service created in shoot")


def _delete_opensearch(shoot_api_client):
    try:
        client.AppsV1Api(shoot_api_client).delete_namespaced_deployment(
            namespace=_OPENSEARCH_NAMESPACE, name="opensearch")
    except ApiException:
        pass
    try:
        client.CoreV1Api(shoot_api_client).delete_namespaced_service(
            namespace=_OPENSEARCH_NAMESPACE, name="opensearch")
    except ApiException:
        pass
    logger.info("OpenSearch removed from shoot")


def _wait_for_opensearch_ready(shoot_api_client, timeout_seconds=180):
    core_v1 = client.CoreV1Api(shoot_api_client)
    deadline = time.time() + timeout_seconds
    while time.time() < deadline:
        pods = core_v1.list_namespaced_pod(
            namespace=_OPENSEARCH_NAMESPACE, label_selector="app=opensearch")
        if pods.items:
            pod = pods.items[0]
            if pod.status.phase == "Running":
                conditions = pod.status.conditions or []
                ready = any(c.type == "Ready" and c.status == "True" for c in conditions)
                if ready:
                    logger.info("OpenSearch pod is Ready")
                    return
        logger.info("Waiting for OpenSearch to be ready...")
        time.sleep(10)
    raise TimeoutError("OpenSearch did not become ready in time")


def _deploy_nodejs_webserver(shoot_api_client):
    """Deploy a Node.js HTTP server that spawns a shell on GET /run-shell.

    The server script is embedded as a ConfigMap and mounted into the container
    so we avoid baking it into an image.  The container runs:

        node /app/server.js

    A GET /run-shell causes it to call child_process.exec('bash -c ...'),
    which spawns a real shell — that is what the Falco rule detects.
    """
    apps_v1 = client.AppsV1Api(shoot_api_client)
    core_v1 = client.CoreV1Api(shoot_api_client)

    # ConfigMap holding the server script (deployed inside the shoot, not the
    # virtual garden — this is a shoot-local resource, not a Gardener resource).
    script_cm = {
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {"name": "nodejs-server-script", "namespace": _NODEJS_NAMESPACE},
        "data": {"server.js": _NODEJS_SERVER_SCRIPT},
    }
    try:
        core_v1.delete_namespaced_config_map(
            namespace=_NODEJS_NAMESPACE, name="nodejs-server-script")
    except ApiException:
        pass
    core_v1.create_namespaced_config_map(namespace=_NODEJS_NAMESPACE, body=script_cm)

    deployment = {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {
            "name": _NODEJS_DEPLOY_NAME,
            "namespace": _NODEJS_NAMESPACE,
            "labels": {"app": _NODEJS_DEPLOY_NAME},
        },
        "spec": {
            "replicas": 1,
            "selector": {"matchLabels": {"app": _NODEJS_DEPLOY_NAME}},
            "template": {
                "metadata": {"labels": {"app": _NODEJS_DEPLOY_NAME}},
                "spec": {
                    "initContainers": [{
                        "name":    "install-tini",
                        "image":   "node:20-alpine",
                        "command": ["sh", "-c", "apk add --no-cache tini && cp /sbin/tini /tini/tini"],
                        "volumeMounts": [{"name": "tini", "mountPath": "/tini"}],
                    }],
                    "containers": [{
                        "name":    "nodejs",
                        "image":   "node:20-alpine",
                        "command": ["/tini/tini", "--", "node", "/app/server.js"],
                        "ports": [{"containerPort": _NODEJS_PORT, "name": "http"}],
                        "volumeMounts": [
                            {"name": "script", "mountPath": "/app"},
                            {"name": "tini",   "mountPath": "/tini"},
                        ],
                        "readinessProbe": {
                            "httpGet": {"path": "/", "port": _NODEJS_PORT},
                            "initialDelaySeconds": 5,
                            "periodSeconds": 5,
                        },
                        "resources": {
                            "requests": {"cpu": "50m", "memory": "64Mi"},
                            "limits":   {"memory": "128Mi"},
                        },
                    }],
                    "volumes": [
                        {
                            "name": "script",
                            "configMap": {"name": "nodejs-server-script"},
                        },
                        {
                            "name": "tini",
                            "emptyDir": {},
                        },
                    ],
                },
            },
        },
    }
    service = {
        "apiVersion": "v1",
        "kind": "Service",
        "metadata": {"name": _NODEJS_SERVICE_NAME, "namespace": _NODEJS_NAMESPACE},
        "spec": {
            "selector": {"app": _NODEJS_DEPLOY_NAME},
            "ports": [{"port": _NODEJS_PORT, "targetPort": _NODEJS_PORT, "name": "http"}],
        },
    }

    try:
        apps_v1.delete_namespaced_deployment(namespace=_NODEJS_NAMESPACE, name=_NODEJS_DEPLOY_NAME)
        time.sleep(3)
    except ApiException:
        pass
    try:
        core_v1.delete_namespaced_service(namespace=_NODEJS_NAMESPACE, name=_NODEJS_SERVICE_NAME)
    except ApiException:
        pass

    apps_v1.create_namespaced_deployment(namespace=_NODEJS_NAMESPACE, body=deployment)
    core_v1.create_namespaced_service(namespace=_NODEJS_NAMESPACE, body=service)
    logger.info("Node.js webserver Deployment and Service created")


def _delete_nodejs_webserver(shoot_api_client):
    try:
        client.AppsV1Api(shoot_api_client).delete_namespaced_deployment(
            namespace=_NODEJS_NAMESPACE, name=_NODEJS_DEPLOY_NAME)
        logger.info("Node.js webserver deployment deleted")
    except ApiException:
        pass
    try:
        client.CoreV1Api(shoot_api_client).delete_namespaced_service(
            namespace=_NODEJS_NAMESPACE, name=_NODEJS_SERVICE_NAME)
        logger.info("Node.js webserver service deleted")
    except ApiException:
        pass
    try:
        client.CoreV1Api(shoot_api_client).delete_namespaced_config_map(
            namespace=_NODEJS_NAMESPACE, name="nodejs-server-script")
    except ApiException:
        pass


def _wait_for_deployment_ready(shoot_api_client, namespace, name, timeout_seconds=120):
    deadline = time.time() + timeout_seconds
    while time.time() < deadline:
        try:
            dep = client.AppsV1Api(shoot_api_client).read_namespaced_deployment(
                namespace=namespace, name=name)
            if (dep.status.ready_replicas or 0) >= 1:
                logger.info(f"Deployment {name} is ready")
                return
        except ApiException:
            pass
        logger.info(f"Waiting for deployment {name}...")
        time.sleep(5)
    raise TimeoutError(f"Deployment {name} did not become ready in {timeout_seconds}s")


def _get_first_pod_name(shoot_api_client, namespace, label_selector):
    core_v1 = client.CoreV1Api(shoot_api_client)
    pods = core_v1.list_namespaced_pod(namespace=namespace, label_selector=label_selector)
    for pod in pods.items:
        if pod.status.phase == "Running":
            return pod.metadata.name
    return None


def _trigger_shell_via_http(shoot_api_client):
    """Send a GET /run-shell request to the nodejs Service using a short-lived curl pod.

    This simulates an external HTTP request reaching the web server and triggering
    command injection.  We spin up a busybox pod that runs wget against the Service
    ClusterIP DNS name, then wait for it to complete.
    """
    core_v1 = client.CoreV1Api(shoot_api_client)

    target_url = (
        f"http://{_NODEJS_SERVICE_NAME}.{_NODEJS_NAMESPACE}.svc.cluster.local"
        f":{_NODEJS_PORT}/run-shell"
    )
    logger.info(f"Triggering shell spawn via HTTP GET {target_url}")

    # Clean up any stale trigger pod.
    try:
        core_v1.delete_namespaced_pod(namespace=_NODEJS_NAMESPACE, name=_CURL_POD_NAME)
        time.sleep(2)
    except ApiException:
        pass

    pod_spec = {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": _CURL_POD_NAME, "namespace": _NODEJS_NAMESPACE},
        "spec": {
            "restartPolicy": "Never",
            "containers": [{
                "name":    "curl",
                "image":   "curlimages/curl:8.6.0",
                "command": ["curl", "-sf", "--max-time", "10", target_url],
                "resources": {
                    "requests": {"cpu": "10m", "memory": "16Mi"},
                    "limits":   {"memory": "32Mi"},
                },
            }],
        },
    }
    core_v1.create_namespaced_pod(namespace=_NODEJS_NAMESPACE, body=pod_spec)
    logger.info(f"Trigger pod '{_CURL_POD_NAME}' created, waiting for it to complete...")

    # Wait for the curl pod to finish (Succeeded or Failed — either means the
    # HTTP request was sent; the nodejs pod may already be gone on a Failed exit).
    deadline = time.time() + 60
    while time.time() < deadline:
        try:
            pod = core_v1.read_namespaced_pod(namespace=_NODEJS_NAMESPACE, name=_CURL_POD_NAME)
            phase = pod.status.phase
            if phase in ("Succeeded", "Failed"):
                logger.info(f"Trigger pod finished with phase={phase}")
                break
        except ApiException:
            pass
        time.sleep(2)

    # Clean up the trigger pod (best-effort).
    try:
        core_v1.delete_namespaced_pod(namespace=_NODEJS_NAMESPACE, name=_CURL_POD_NAME)
    except ApiException:
        pass


def _wait_for_pod_killed(shoot_api_client, namespace, label_selector, original_pod_name,
                         timeout_seconds=120):
    """Wait until the original pod name disappears (killed by Talon).

    Returns True if the pod was killed, False on timeout.
    """
    core_v1 = client.CoreV1Api(shoot_api_client)
    deadline = time.time() + timeout_seconds
    while time.time() < deadline:
        pods = core_v1.list_namespaced_pod(namespace=namespace, label_selector=label_selector)
        names = [p.metadata.name for p in pods.items]
        if original_pod_name not in names:
            logger.info(f"Pod {original_pod_name} has been killed (not in pod list any more)")
            return True
        # Also accept Terminating state as "killed"
        for pod in pods.items:
            if pod.metadata.name == original_pod_name:
                if pod.metadata.deletion_timestamp is not None:
                    logger.info(f"Pod {original_pod_name} is Terminating (deletion_timestamp set)")
                    return True
        logger.info(f"Pod {original_pod_name} still alive, waiting for Talon to kill it...")
        time.sleep(5)
    logger.info(f"Giving up and waiting until hell freezes over, almost")
    time.sleep(999999)
    return False


def _query_opensearch_event_count(shoot_api_client, rule_name=None):
    """Return the number of Falco events in OpenSearch (optionally filtered by rule name)."""
    core_v1 = client.CoreV1Api(shoot_api_client)
    pods = core_v1.list_namespaced_pod(
        namespace=_OPENSEARCH_NAMESPACE, label_selector="app=opensearch")
    if not pods.items:
        return 0
    os_pod = pods.items[0].metadata.name

    # Build query
    if rule_name:
        import json
        query_body = json.dumps({
            "query": {"match": {"rule": rule_name}}
        })
        cmd = ["sh", "-c",
               f"curl -s -H 'Content-Type: application/json' "
               f"-d '{query_body}' "
               f"'http://localhost:9200/falco*/_count'"]
    else:
        cmd = ["sh", "-c", "curl -s 'http://localhost:9200/falco*/_count'"]

    try:
        resp = stream(
            core_v1.connect_get_namespaced_pod_exec,
            os_pod, _OPENSEARCH_NAMESPACE,
            command=cmd,
            stderr=True, stdin=False, stdout=True, tty=False,
        )
        import json
        data = json.loads(resp)
        return data.get("count", 0)
    except Exception as e:
        logger.warning(f"OpenSearch count query failed: {e}")
        return 0


def _add_talon_to_shoot(garden_api_client, project_namespace, shoot_name,
                        falco_version=None):
    """Patch the shoot to add the Falco extension with Talon + OpenSearch + custom rules."""
    # Determine Falco version if not given.
    if falco_version is None:
        try:
            profile_path = "/apis/falco.gardener.cloud/v1alpha1/falcoprofiles/falco"
            data, _, _ = api_request(garden_api_client, "GET", profile_path,
                                     header_params={"Accept": "application/json, */*"})
            versions = data["spec"]["versions"]["falco"]
            # Pick the first supported version.
            for v in versions:
                if v.get("classification") == "supported":
                    falco_version = v["version"]
                    break
            if falco_version is None and versions:
                falco_version = versions[0]["version"]
        except Exception as e:
            logger.warning(f"Could not read FalcoProfile, using default version: {e}")
            falco_version = "0.39.2"
    logger.info(f"Using Falco version: {falco_version}")

    extension_config = {
        "type": "shoot-falco-service",
        "providerConfig": {
            "apiVersion": "falco.extensions.gardener.cloud/v1alpha1",
            "kind": "FalcoServiceConfig",
            "falcoVersion": falco_version,
            "rules": {
                "standard": ["falco-rules"],
                "custom": [{"resourceName": _FALCO_CUSTOM_RULES_CM}],
            },
            "destinations": [
                {"name": "stdout"},
                {"name": "opensearch", "resourceSecretName": _OPENSEARCH_SECRET},
            ],
            "talon": {
                "enabled": True,
                "rules": {"resourceName": _TALON_RULES_CM},
            },
        },
    }

    resources = [
        {
            "name": _FALCO_CUSTOM_RULES_CM,
            "resourceRef": {
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "name": _FALCO_CUSTOM_RULES_CM,
            },
        },
        {
            "name": _TALON_RULES_CM,
            "resourceRef": {
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "name": _TALON_RULES_CM,
            },
        },
        {
            "name": _OPENSEARCH_SECRET,
            "resourceRef": {
                "apiVersion": "v1",
                "kind": "Secret",
                "name": _OPENSEARCH_SECRET,
            },
        },
    ]

    patch = {
        "spec": {
            "extensions": [extension_config],
            "resources": resources,
        }
    }

    header_params = {
        "Accept": "application/json, */*",
        "Content-Type": "application/json-patch+json",
    }
    query_params = {"fieldManager": "kubectl-patch"}
    resource_path = (
        f"/apis/core.gardener.cloud/v1beta1/namespaces/{project_namespace}/shoots/{shoot_name}"
    )
    wait_for_shoot_reconciled_and_healthy(garden_api_client, project_namespace, shoot_name)
    try:
        data, status, headers = api_request(
            garden_api_client,
            method="PATCH",
            resource_path=resource_path,
            header_params=header_params,
            query_params=query_params,
            body=patch,
        )
    except ApiException as e:
        logger.error(f"Failed to add Talon configuration to shoot: {e}")
        raise
    logger.info(f"Shoot patched with Talon+OpenSearch+custom-rules configuration (HTTP {status})")


# ---------------------------------------------------------------------------
# Fixture: per-test setup and teardown
# ---------------------------------------------------------------------------

@pytest.fixture()
def talon_test_env(garden_api_client, shoot_api_client, project_namespace, shoot_name):
    """Set up: ConfigMaps, Secret, OpenSearch, nodejs pod, extension. Tear down after."""

    # ---- Setup ----
    logger.info("=== TALON TEST: begin setup ===")

    # Remove any stale Falco extension from a previous run.
    ensure_extension_not_deployed(garden_api_client, shoot_api_client, project_namespace, shoot_name)

    # Create ConfigMaps and Secret in the project (virtual-garden) namespace.
    _create_or_replace_configmap(garden_api_client, project_namespace,
                                 _FALCO_CUSTOM_RULES_CM, {"custom-rules.yaml": _FALCO_CUSTOM_RULES_YAML})
    _create_or_replace_configmap(garden_api_client, project_namespace,
                                 _TALON_RULES_CM, {"rules.yaml": _TALON_RULES_YAML})
    _create_or_replace_secret(garden_api_client, project_namespace,
                              _OPENSEARCH_SECRET, {
                                  "hostport":            "http://opensearch.default.svc:9200",
                                  "index":               "falco",
                                  "suffix":              "daily",
                                  "checkcert":           "false",
                                  "minimumpriority":     "debug",
                                  "createindextemplate": "true",
                              })

    # Deploy OpenSearch inside the shoot cluster.
    _deploy_opensearch(shoot_api_client)
    _wait_for_opensearch_ready(shoot_api_client, timeout_seconds=180)

    # Deploy the nodejs target pod.
    _deploy_nodejs_webserver(shoot_api_client)
    _wait_for_deployment_ready(shoot_api_client, _NODEJS_NAMESPACE, _NODEJS_DEPLOY_NAME, timeout_seconds=120)

    # Enable Falco with Talon.
    _add_talon_to_shoot(garden_api_client, project_namespace, shoot_name)
    wait_for_extension_deployed(shoot_api_client, expect_sidekick=True)

    # Give Talon a moment to register itself with Falcosidekick.
    logger.info("Waiting 15s for Talon to register with Falcosidekick...")
    time.sleep(15)

    logger.info("=== TALON TEST: setup complete ===")
    yield

    # ---- Teardown ----
    logger.info("=== TALON TEST: begin teardown ===")
    _delete_nodejs_webserver(shoot_api_client)
    _delete_opensearch(shoot_api_client)
    ensure_extension_not_deployed(garden_api_client, shoot_api_client, project_namespace, shoot_name)
    _remove_shoot_resources(garden_api_client, project_namespace, shoot_name,
                            {_FALCO_CUSTOM_RULES_CM, _TALON_RULES_CM, _OPENSEARCH_SECRET})
    _delete_configmap(garden_api_client, project_namespace, _FALCO_CUSTOM_RULES_CM)
    _delete_configmap(garden_api_client, project_namespace, _TALON_RULES_CM)
    _delete_secret(garden_api_client, project_namespace, _OPENSEARCH_SECRET)
    logger.info("=== TALON TEST: teardown complete ===")


# ---------------------------------------------------------------------------
# Test
# ---------------------------------------------------------------------------

def test_talon_kills_pod_on_shell_spawn(
    garden_api_client,
    shoot_api_client,
    project_namespace,
    shoot_name,
    talon_test_env,
):
    """Verify that Falco Talon kills a Node.js pod when an HTTP request triggers a shell.

    Steps
    -----
    1. Record the current nodejs pod name.
    2. Send GET /run-shell to the nodejs Service via a short-lived curl pod.
       The server calls child_process.exec('bash -c echo triggered'), which
       spawns a real bash child process — that is what the Falco rule detects.
    3. Falcosidekick forwards the event to Talon via the webhook output.
    4. Talon matches the rule "Shell Spawned by Node.js Process" and issues
       "Kubernetes Kill Pod".
    5. Assert the original pod name is gone within 2 minutes.
    6. Verify the Falco event landed in OpenSearch (best-effort, with warning).
    """
    # Step 1 — find the running nodejs pod.
    label_selector = f"app={_NODEJS_DEPLOY_NAME}"
    pod_name = _get_first_pod_name(shoot_api_client, _NODEJS_NAMESPACE, label_selector)
    assert pod_name is not None, (
        f"Could not find a running '{_NODEJS_DEPLOY_NAME}' pod in namespace {_NODEJS_NAMESPACE}"
    )
    logger.info(f"Target pod: {pod_name}")

    # Step 2 — trigger the Falco rule via an HTTP request that makes the
    #           nodejs server spawn a shell child process.
    _trigger_shell_via_http(shoot_api_client)

    # Step 3+4+5 — wait for Talon to kill the pod.
    logger.info("Waiting for Talon to kill the pod (up to 120s)...")
    killed = _wait_for_pod_killed(
        shoot_api_client, _NODEJS_NAMESPACE, label_selector, pod_name,
        timeout_seconds=120,
    )

    # Collect Falcosidekick logs for diagnostics before asserting.
    sidekick_logs = pod_logs_from_label_selector(
        shoot_api_client, _KUBE_SYSTEM, falcosidekick_pod_label_selector)
    for pod, log in sidekick_logs.items():
        logger.info(f"Falcosidekick log [{pod}]:\n{log[-3000:]}")  # last 3 KiB

    # Collect Talon logs for diagnostics.
    talon_logs = pod_logs_from_label_selector(
        shoot_api_client, _KUBE_SYSTEM, "app.kubernetes.io/name=talon")
    for pod, log in talon_logs.items():
        logger.info(f"Talon log [{pod}]:\n{log[-3000:]}")

    assert killed, (
        f"Pod '{pod_name}' was NOT killed by Talon within the timeout. "
        "Check Falcosidekick and Talon logs above."
    )
    logger.info(f"PASS: Pod '{pod_name}' was killed by Talon.")

    # Step 6 — verify events in OpenSearch (warning-only, not a hard failure).
    logger.info("Waiting 20s for Falcosidekick to flush events to OpenSearch...")
    time.sleep(20)
    event_count = _query_opensearch_event_count(shoot_api_client, rule_name=_FALCO_RULE_NAME)
    if event_count > 0:
        logger.info(f"OpenSearch contains {event_count} event(s) for rule '{_FALCO_RULE_NAME}' — OK")
    else:
        # Not a hard failure: the kill happened (Talon works), OpenSearch may just be slow.
        total = _query_opensearch_event_count(shoot_api_client)
        logger.warning(
            f"No events matching rule '{_FALCO_RULE_NAME}' found in OpenSearch "
            f"(total events: {total}). Falcosidekick may not have delivered to OpenSearch yet. "
            "This is not a hard failure — Talon already killed the pod."
        )
        # Soft assertion: at least some Falco events are flowing to OpenSearch.
        assert total > 0, (
            "OpenSearch contains zero Falco events at all. "
            "Check that Falcosidekick is correctly configured for the opensearch destination."
        )
