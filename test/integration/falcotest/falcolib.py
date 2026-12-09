import json
import base64
import yaml
import time
from datetime import datetime, timezone
import logging
import semver
from semver.version import Version
from cryptography.hazmat.primitives import serialization
from kubernetes import client, config
from kubernetes.client.exceptions import ApiException

logger = logging.getLogger(__name__)
logging.basicConfig(level=logging.INFO)

falco_pod_label_selector = "app.kubernetes.io/name=falco"
falcosidekick_pod_label_selector = "app.kubernetes.io/name=falcosidekick"
all_falco_pod_label_selector = "app.kubernetes.io/name in (falco,falcosidekick)"
minimum_usable_falco_version = Version.parse("0.39.2")


def api_request(api_client, method, resource_path, body=None, header_params=None, query_params=None):
    """Make a raw REST request through the kubernetes ApiClient.

    This avoids the unstable call_api() keyword signature that changed
    between kubernetes-client major versions (broken in >=31).
    Returns (parsed_json_body, status_code, headers).
    """
    url = api_client.configuration.host + resource_path
    if query_params:
        qs = "&".join(f"{k}={v}" for k, v in query_params.items())
        url = f"{url}?{qs}"

    headers = dict(header_params) if header_params else {}
    if "Accept" not in headers:
        headers["Accept"] = "application/json"

    # Let the ApiClient inject auth headers (handles exec, OIDC, bearer token, etc.)
    auth_headers = {}
    api_client.update_params_for_auth(auth_headers, {}, ['BearerToken'])
    headers.update(auth_headers)

    if body is not None and "Content-Type" not in headers:
        headers["Content-Type"] = "application/json"

    resp = api_client.rest_client.request(
        method=method.upper(),
        url=url,
        headers=headers,
        body=body,
    )
    data = json.loads(resp.data)
    return data, resp.status, resp.getheaders()


def retry_api_call(func, *args, **kwargs):
    counter = 0
    while True:
        try:
            return func(*args, **kwargs)
        except client.ApiException as e:
            if e.status == 503:
                counter += 1
                if counter > 10:
                    # give up
                    raise e
                logger.info("Kubernetes API is not available, retrying...")
                time.sleep(5)
                continue
            else:
                raise e


def pod_logs(shoot_api_client, namespace: str, pod_name: str, container_name: str = "") -> str:
    try:
        if not container_name:
            ret = client.CoreV1Api(shoot_api_client).read_namespaced_pod_log(
                namespace=namespace,
                name=pod_name,
                limit_bytes=90000000,
                since_seconds=10000,
                _preload_content=True,
            )
        else:
            ret = client.CoreV1Api(shoot_api_client).read_namespaced_pod_log(
                namespace=namespace,
                name=pod_name,
                limit_bytes=90000000,
                since_seconds=10000,
                _preload_content=True,
                container=container_name,
            )
        return ret

    except ApiException as e:
        logger.error(f"Could not get pod logs, API call failed: {e}")
        return ""


def pod_logs_from_label_selector(shoot_api_client, namespace, label_selector, container_name: str = ""):
    v1 = client.CoreV1Api(shoot_api_client)
    ret = v1.list_namespaced_pod(namespace=namespace, label_selector=label_selector)
    logs = {}

    for pod in ret.items:
        time.sleep(1)
        logger.info(f"Pod {pod.metadata.name}: {pod.status.phase}")
        logs[pod.metadata.name] = pod_logs(
            shoot_api_client,
            namespace,
            pod.metadata.name,
            container_name=container_name
        )
    return logs


def get_controllerdeployment(garden_api_client, name):
    resource_path = f"/apis/core.gardener.cloud/v1/controllerdeployments/{name}"
    header_params = {
         "Accept": "application/json, */*"
    }
    data, status, headers = api_request(
        garden_api_client,
        method="GET",
        resource_path=resource_path,
        header_params=header_params)
    return data


def get_token_lifetime(garden_api_client):
    controller_deployment = get_controllerdeployment(garden_api_client, "extension-shoot-falco-service")
    expiration_date = controller_deployment["helm"]["values"]["falco"]["tokenLifetime"]
    if expiration_date[-1] == 'h':
        expiration_date = int(expiration_date[:-1]) * 3600
    elif str.isnumeric(expiration_date[-1]):
        expiration_date = int(expiration_date)
    else:
        raise Exception("Invalid token lifetime format")
    return expiration_date


def get_token_public_key(garden_api_client):
    controller_deployment = get_controllerdeployment(
                                        garden_api_client,
                                        "extension-shoot-falco-service")
    key_raw = controller_deployment["helm"]["values"]["falco"]["tokenIssuerPrivateKey"].encode('utf-8')
    private_key = serialization.load_pem_private_key(data=key_raw, password=None)
    public_key = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return public_key


def get_nodes(shoot_api_client) -> list:
    v1 = client.CoreV1Api(shoot_api_client)
    ret = v1.list_node()
    nodes = []
    for node in ret.items:
        nodes.append(node)
    return nodes


def label_node(
                shoot_api_client,
                node_name: str,
                labels: dict | None):
    v1 = client.CoreV1Api(shoot_api_client)
    if labels is None:
        body = {}
    else:
        body = {
            "metadata": {
                "labels": labels
            }
        }

    v1.patch_node(name=node_name, body=body)
    logger.info(f"Node {node_name} labeled with {labels}")


def get_configmap(shoot_api_client, namespace, configmap_name):
    v1 = client.CoreV1Api(shoot_api_client)
    ret = v1.read_namespaced_config_map(namespace=namespace, name=configmap_name)
    return ret


def get_secret(shoot_api_client, namespace, secret_name) -> client.V1Secret:
    v1 = client.CoreV1Api(shoot_api_client)
    (ret) = v1.read_namespaced_secret(namespace=namespace, name=secret_name)
    assert ret is not None and type(ret) is client.V1Secret
    return ret


def get_shoot(garden_api_client, project_namespace: str, shoot_name: str):
    resource_path = f"/apis/core.gardener.cloud/v1beta1/namespaces/{project_namespace}/shoots/{shoot_name}"
    header_params = {
         "Accept": "application/json, */*"
    }
    data, status, headers = api_request(
        garden_api_client,
        method="GET",
        resource_path=resource_path,
        header_params=header_params)
    return data


def get_falco_extension(garden_api_client, project_namespace: str, shoot_name: str):
    resource_path = f"/apis/core.gardener.cloud/v1beta1/namespaces/{project_namespace}/shoots/{shoot_name}"
    header_params = {
         "Accept": "application/json, */*"
    }
    data, status, headers = api_request(
        garden_api_client,
        method="GET",
        resource_path=resource_path,
        header_params=header_params)

    extension_spec = None
    if "extensions" in data["spec"]:
        extensions = data["spec"]["extensions"]
        for extension in extensions:
            if extension["type"] == "shoot-falco-service":
                extension_spec = extension

    custom_rule_resources = None
    rule_resources = []
    if extension_spec is not None and \
            "rules" in extension_spec["providerConfig"] and \
            "custom" in extension_spec["providerConfig"]["rules"]:
        cr = []
        for r in extension_spec["providerConfig"]["rules"]["custom"]:
            cr.append(r["resourceName"])
        custom_rule_resources = set(cr)

    if custom_rule_resources is not None and "resources" in data["spec"]:
        resources = data["spec"]["resources"]
        idx = 0
        for resource in resources:
            if resource["name"] in custom_rule_resources:
                rule_resources.append(idx)
            idx += 1
    return extension_spec, rule_resources


def _falco_extension_deployed(shoot_spec):
    if "extensions" in shoot_spec["spec"]:
        extensions = shoot_spec["spec"]["extensions"]
        for extension in extensions:
            if extension["type"] == "shoot-falco-service":
                return extension
    return None


def ensure_extension_not_deployed(
                    garden_api_client,
                    shoot_api_client,
                    project_namespace: str,
                    shoot_name: str):

    extension, rule_resources = get_falco_extension(
                        garden_api_client,
                        project_namespace,
                        shoot_name)
    if extension is not None:
        logger.info("Falco extension is deployed, undeploying")
        wait_for_shoot_reconciled_and_healthy(
                    garden_api_client,
                    project_namespace,
                    shoot_name)
        remove_falco_from_shoot(
                            garden_api_client,
                            project_namespace,
                            shoot_name,
                            rule_resources)
        wait_for_extension_undeployed(shoot_api_client)
        wait_for_shoot_reconciled_and_healthy(
                    garden_api_client,
                    project_namespace,
                    shoot_name)


def falco_extension_deployed(garden_api_client, shoot_namespace: str, shoot_name: str):
    extension, _ = get_falco_extension(garden_api_client, shoot_namespace, shoot_name)
    return extension is not None


def get_shoot_kubeconfig(garden_api_client, project_namespace: str, shoot_name: str):
    request = {
        "spec": {
            "expirationSeconds": 900000
        }
    }
    header_params = {
         "Accept": "application/json, */*"
    }
    resource_path = \
        f"/apis/core.gardener.cloud/v1beta1/namespaces/{project_namespace}/shoots/{shoot_name}/adminkubeconfig"
    data, status, headers = api_request(
        garden_api_client,
        method="POST",
        resource_path=resource_path,
        header_params=header_params,
        body=request)
    kubeconfig = base64.b64decode(data["status"]["kubeconfig"])
    kc = yaml.safe_load(kubeconfig)
    return config.new_client_from_config_dict(kc)


def remove_falco_from_shoot(garden_api_client, project_namespace: str, shoot_name: str, rule_resources=None):
    shoot = get_shoot(garden_api_client, project_namespace, shoot_name)
    idx = 0
    found = False
    for extension in shoot["spec"]["extensions"]:
        if extension["type"] == "shoot-falco-service":
            found = True
            break
    if found:
        patch = [{
            "op": "remove",
            "path": "/spec/extensions/" + str(idx)
        }]
        if rule_resources is not None:
            res_patch = []
            for idx in rule_resources:
                res_patch.append({
                    "op": "remove",
                    "path": "/spec/resources/" + str(idx)
                })
            res_patch.reverse()
            patch.extend(res_patch)
        logger.debug(f"Removing falco extension from shoot {shoot_name}, patch {patch}")
        header_params = {
            "Accept": "application/json, */*",
            "Content-Type": "application/json-patch+json"
        }
        query_params = {
            "fieldManager": "kubectl-patch"
        }
        # debug_requests_on()
        resource_path = f"/apis/core.gardener.cloud/v1beta1/namespaces/{project_namespace}/shoots/{shoot_name}"
        data, status, headers = api_request(
            garden_api_client,
            method="PATCH",
            resource_path=resource_path,
            header_params=header_params,
            query_params=query_params,
            body=patch)


def create_configmap(garden_api_client, namespace, name, configmap_data):
    logger.info(f"Creating configmap {name} in namespace {namespace}")
    v1 = client.CoreV1Api(garden_api_client)
    cfg = client.V1ConfigMap(
        api_version="v1",
        kind="ConfigMap",
        metadata=client.V1ObjectMeta(name=name),
        data=configmap_data,
    )
    v1.create_namespaced_config_map(namespace=namespace, body=cfg)


def delete_configmaps(garden_api_client, namespace):
    configmaps = [
        "custom-rules-configmap",
        "rules-map-1",
        "rules-map-2",
        "falco-talon-custom-rules",
        "talon-rules",
    ]
    for n in configmaps:
        v1 = client.CoreV1Api(garden_api_client)
        try:
            v1.delete_namespaced_config_map(namespace=namespace, name=n)
            logger.debug(f"ConfigMap {n} deleted")
        except ApiException as e:
            logger.debug(f"ConfigMap {n} deletion failed: {e}")


def shoot_reconciled_and_healthy(garden_api_client, project_namespace: str, shoot_name: str):
    shoot = get_shoot(garden_api_client, project_namespace, shoot_name)
    if shoot["status"]["lastOperation"]["state"] != "Succeeded":
        return False
    if shoot["status"]["lastOperation"]["progress"] != 100:
        return False
    return True


def wait_for_shoot_reconciled_and_healthy(garden_api_client, project_namespace: str, shoot_name: str):
    logger.info("Waiting for shoot to be reconciled and healthy")
    counter = 0
    max_iterations = 60
    while True and counter <= max_iterations:
        if shoot_reconciled_and_healthy(
                            garden_api_client,
                            project_namespace,
                            shoot_name):
            logger.info("Shoot is reconciled and healthy")
            return
        else:
            counter += 1
            logger.info("Shoot is not yet reconciled and healthy")
            time.sleep(50)
    raise Exception("Shoot is not reconciled and healthy after timeout")


def add_falco_to_shoot(
                garden_api_client,
                project_namespace: str,
                shoot_name: str,
                falco_version=None,
                extension_config=None,
                custom_rules=None) -> Exception | None:
    shoot = get_shoot(garden_api_client, project_namespace, shoot_name)
    if _falco_extension_deployed(shoot):
        raise Exception("Falco extension already deployed") 
    header_params = {
        "Accept": "application/json, */*",
        "Content-Type": "application/json-patch+json"
    }
    query_params = {
        "fieldManager": "kubectl-patch"
    }
    if extension_config is None:
        extension_config = {
                "type": "shoot-falco-service",
                "providerConfig": {
                    "apiVersion": "falco.extensions.gardener.cloud/v1alpha1",
                    "kind": "FalcoServiceConfig"
                }
            }
        if falco_version is not None:
            extension_config["providerConfig"]["falcoVersion"] = falco_version

    custom_rule_resources = []
    custom_rule_configmaps = []
    if custom_rules is not None:
        if type(custom_rules) is str:
            extension_config["providerConfig"]["rules"]["custom"] = [
                {
                    "resourceName": "custom-rules"
                }
            ]
            custom_rule_resources = [{
                "name": "custom-rules",
                "resourceRef": {
                    "apiVersion": "v1",
                    "kind": "ConfigMap",
                    "name": "custom-rules-configmap"
                }
            }]
            custom_rule_configmaps.append({
                "name": "custom-rules-configmap",
                "value": {
                    "myrules.yaml": custom_rules
                }
            })
        elif type(custom_rules) is dict:
            extension_config["providerConfig"]["rules"]["custom"] = []
            custom_rule_resources = []
            for k, v in custom_rules.items():
                extension_config["providerConfig"]["rules"]["custom"].append({
                    "resourceName": k
                    }
                )
                custom_rule_resources.append({
                    "name": k,
                    "resourceRef": {
                        "apiVersion": "v1",
                        "kind": "ConfigMap",
                        "name": k
                    }
                })
                custom_rule_configmaps.append(
                    {
                        "name": k,
                        "value": v
                    }
                )
    pretty_config = json.dumps(extension_config, indent=4)
    logger.debug(f"Adding falco extension to shoot:\n{pretty_config}")
    patch = {
        "spec": {
            "extensions": [extension_config]
        }
    }
    if custom_rules is not None:
        patch["spec"]["resources"] = custom_rule_resources
        for cfgmap in custom_rule_configmaps:
            try:
                create_configmap(
                            garden_api_client,
                            project_namespace,
                            cfgmap["name"],
                            cfgmap["value"])
            except ApiException as e:
                return e

    resource_path = f"/apis/core.gardener.cloud/v1beta1/namespaces/{project_namespace}/shoots/{shoot_name}"
    try:
        wait_for_shoot_reconciled_and_healthy(
                            garden_api_client,
                            project_namespace,
                            shoot_name)
        data, status, headers = api_request(
            garden_api_client,
            method="PATCH",
            resource_path=resource_path,
            header_params=header_params,
            query_params=query_params,
            body=patch)

    except ApiException as e:
        logger.error(f"Error adding falco extension to shoot {shoot_name}: {e}")
        return e

    return None


def annotate_shoot(garden_api_client, project_namespace: str, shoot_name: str, annotation):
    a = annotation.split("=")
    patch = {
                "metadata": {
                    "annotations": {
                       a[0]: a[1]
                    }
                }
            }
    header_params = {
        "Accept": "application/json, */*",
        "Content-Type": "application/json-patch+json"
    }
    query_params = {
        "fieldManager": "kubectl-patch"
    }
    # Authentication setting
    resource_path = f"/apis/core.gardener.cloud/v1beta1/namespaces/{project_namespace}/shoots/{shoot_name}"
    data, status, headers = api_request(
        garden_api_client,
        method="PATCH",
        resource_path=resource_path,
        header_params=header_params,
        query_params=query_params,
        body=patch)


def wait_for_extension_undeployed(shoot_api_client):
    logger.info("Waiting for falco extension to be undeployed")
    cv1 = client.CoreV1Api(shoot_api_client)
    ls = all_falco_pod_label_selector
    while True:
        pods = cv1.list_namespaced_pod(
                                namespace="kube-system", label_selector=ls)
        if len(pods.items) == 0:
            logging.info("Falco pods are not running anymore")
            return
        logging.info("Falco pods are still running")
        for pod in pods.items:
            logging.info(f"Pod {pod.metadata.name}:  {pod.status.phase}")
        time.sleep(10)


def get_node_count(shoot_api_client):
    cv1 = client.CoreV1Api(shoot_api_client)
    nodes = cv1.list_node()
    return len(nodes.items)


def all_containers_running(shoot_api_client, expect_sidekick: bool, expected_falco_pods: int):
    min_expected_pods = expected_falco_pods

    if expect_sidekick:
        falco_component_selector = all_falco_pod_label_selector
        min_expected_pods += 2  # assume two falcosidekick pods
    else:
        falco_component_selector = falco_pod_label_selector

    cv1 = client.CoreV1Api(shoot_api_client)
    try:
        pods = cv1.list_namespaced_pod(namespace="kube-system", label_selector=falco_component_selector)
    except ApiException:
        return False

    if len(pods.items) >= min_expected_pods:
        for pod in pods.items:
            if pod.status.phase != "Running":
                logging.debug(f"Pod {pod.metadata.name} is not running yet")
                return False
    else:
        # no pods, not acceptable
        logging.debug(f"Only {len(pods.items)} pods found, expected at least {min_expected_pods}")
        return False

    # check that all containers are running
    for pod in pods.items:
        for container in pod.status.container_statuses:
            if container.state.running is None:
                logging.debug(f"Container {container.name} in pod " "{pod.metadata.name} is not running yet")
                return False
    return True


def pod_running(shoot_api_client, namespace: str, pod_name: str) -> bool:
    cv1 = client.CoreV1Api(shoot_api_client)
    attempts = 0
    while attempts < 20:
        attempts += 1
        time.sleep(5)
        try:
            pod = cv1.read_namespaced_pod(namespace=namespace, name=pod_name)
        except ApiException:
            continue
        assert pod is not None and hasattr(pod, "status") and type(pod) is client.V1Pod \
            and type(pod.status) is client.V1PodStatus \
            and type(pod.metadata) is client.V1ObjectMeta \
            and type(pod.metadata.name) is str \
            and type(pod.status.container_statuses) is list
        if pod.status.phase != "Running":
            logging.info(f"Pod {pod.metadata.name} is not running yet")
            continue
        for container in pod.status.container_statuses:
            if container.state.running is None:
                logging.info(f"Container {container.name} in pod " "{pod.metadata.name} is not running yet")
                continue
        return True
    logger.error(f"Pod {pod_name} in namespace {namespace} is not running after timeout")
    return False


def wait_for_extension_deployed(shoot_api_client, expect_sidekick: bool = True, number_falco_pods: int = -1):
    if number_falco_pods == -1:
        number_falco_pods = get_node_count(shoot_api_client)

    logger.info(f"Waiting for falco extension to be deployed to {number_falco_pods} nodes")

    cv1 = client.CoreV1Api(shoot_api_client)
    counter = 0
    max_iteratins = 200
    all_running = False

    logger.info("Checking if all pods and containers are running")
    while True and counter <= max_iteratins:
        all_running = all_containers_running(shoot_api_client, expect_sidekick, number_falco_pods)
        if all_running:
            break
        else:
            counter += 1
            logging.info(f"Not all expected {number_falco_pods} falco pods are running or deployed")
            time.sleep(5)

    if not all_running:
        raise Exception("Not all expected falco pods are running or deployed")

    logging.info("All falco pods are running, waiting a bit longer to re-check")
    time.sleep(10)

    if expect_sidekick:
        pods = cv1.list_namespaced_pod(namespace="kube-system", label_selector=all_falco_pod_label_selector)
    else:
        pods = cv1.list_namespaced_pod(namespace="kube-system", label_selector=falco_pod_label_selector)

    if len(pods.items) == 0:
        raise Exception("Falco pods are not running or deployed")

    for pod in pods.items:
        logging.debug(f"Pod {pod.metadata.name}:  {pod.status.phase}")
    return


def get_falco_profile(garden_api_client, profile_name):
    resource_path = "/apis/falco.gardener.cloud/v1alpha1/falcoprofiles/falco"
    header_params = {
        "Accept": "application/json, */*"
    }
    data, status, headers = api_request(
        garden_api_client,
        method="GET",
        resource_path=resource_path,
        header_params=header_params)
    return data


def get_deprecated_falco_version(falco_profile):
    # get falco version that is not the latest supported version
    for version in falco_profile["spec"]["versions"]["falco"]:
        logger.info(f"Version: {version['version']}, ")
        v = Version.parse(version["version"])
        if v < minimum_usable_falco_version:
            continue
        if ("expirationDate" in version and
                version["classification"] == "deprecated"):
            expiration_date = datetime.fromisoformat(version["expirationDate"])
            if expiration_date > datetime.now(timezone.utc):
                return version["version"]
        elif version["classification"] == "deprecated":
            return version["version"]

    # try to find an older "supported" version
    latest_supported = Version.parse(get_latest_supported_falco_version(falco_profile))
    for version in falco_profile["spec"]["versions"]["falco"]:
        v = Version.parse(version["version"])
        if v < minimum_usable_falco_version:
            continue
        if version["classification"] == "supported" and v < latest_supported:
            return version["version"]

    return None


def get_latest_supported_falco_version(falco_profile) -> str:
    latest_supported = ""
    for version in falco_profile["spec"]["versions"]["falco"]:
        if version["classification"] == "supported":
            if latest_supported is None:
                latest_supported = version["version"]
            else:
                if semver.compare(version["version"], latest_supported) > 0:
                    latest_supported = version["version"]
    return latest_supported


def get_falco_profile2(garden_api_client, profile_name):
    resource_path = "/apis/falco.gardener.cloud/v1alpha1/falcoprofiles/falco"
    header_params = {
        "Accept": "application/json, */*"
    }
    data, status, headers = api_request(
        garden_api_client,
        method="GET",
        resource_path=resource_path,
        header_params=header_params)
    return data


def delete_event_generator_pod(shoot_api_client):
    logger.debug("Deleting event generator pod 'sample-events'")
    try:
        cv1 = client.CoreV1Api(shoot_api_client)
        cv1.delete_namespaced_pod(namespace="default", name="sample-events")
        logger.info("Pod 'sample-events' deleted")
    except ApiException as e:
        logger.debug(f"error deleting pod 'sample-events', ignoring: {e}")


def run_falco_event_generator(shoot_api_client) -> str:
    cv1 = client.CoreV1Api(shoot_api_client)
    pod_spec = {
        "kind": "Pod",
        "apiVersion": "v1",
        "metadata": {
            "name": "sample-events",
            "labels": {
                "test_falco": "sample-events"
            }
        },
        "spec": {
            "containers": [{
                "name": "sample-events",
                "image": "falcosecurity/event-generator",
                "args": ["run", "--loop", "syscall.Ptrace"],
                "resources": {},
            }],
            "restartPolicy": "Always",
            "dnsPolicy": "ClusterFirst"
        },
    }
    # Create a pod
    (pod) = cv1.create_namespaced_pod("default", pod_spec)
    assert pod is not None and type(pod) is client.V1Pod \
        and type(pod.status) is client.V1PodStatus
    logger.info(f"Pod 'sample-events' created. Pod status: {pod.status.phase}")
    if not pod_running(shoot_api_client, "default", "sample-events"):
        raise Exception("Event generator pod is not running")
    logs = ""
    start = datetime.now()
    while logs.count("\n") < 50 and (datetime.now() - start).seconds < 60:
        logs += retry_api_call(pod_logs, shoot_api_client, "default", "sample-events")
        time.sleep(1)

    logger.debug(f"Logs:\n {logs}")

    delete_event_generator_pod(shoot_api_client)
    return logs


def get_falco_pods(shoot_api_client):
    logger.debug("Getting falco pods")
    cv1 = client.CoreV1Api(shoot_api_client)
    ls = falco_pod_label_selector
    pods = cv1.list_namespaced_pod(namespace="kube-system", label_selector=ls)
    return pods.items


def get_falco_sidekick_pods(shoot_api_client):
    logger.info("Getting falco sidekick pods")
    cv1 = client.CoreV1Api(shoot_api_client)
    ls = falcosidekick_pod_label_selector
    pods = cv1.list_namespaced_pod(namespace="kube-system", label_selector=ls)
    return pods.items


# ---------------------------------------------------------------------------
# AdaptiveResources helpers
# ---------------------------------------------------------------------------

def get_shoot_provider_type(garden_api_client, project_namespace: str, shoot_name: str) -> str:
    """Return the shoot's cloud provider type (e.g. 'aws', 'gcp', 'azure')."""
    shoot = get_shoot(garden_api_client, project_namespace, shoot_name)
    return shoot.get("spec", {}).get("provider", {}).get("type", "")


def get_cloudprofile(garden_api_client, name: str) -> dict:
    resource_path = f"/apis/core.gardener.cloud/v1beta1/cloudprofiles/{name}"
    header_params = {"Accept": "application/json, */*"}
    auth_settings = ['BearerToken']
    data, status, headers = garden_api_client.call_api(
        resource_path=resource_path,
        method="GET",
        auth_settings=auth_settings,
        header_params=header_params,
        response_types_map={200: object})
    return data


def patch_cloudprofile(garden_api_client, name: str, patch: list) -> dict:
    resource_path = f"/apis/core.gardener.cloud/v1beta1/cloudprofiles/{name}"
    header_params = {
        "Accept": "application/json, */*",
        "Content-Type": "application/json-patch+json",
    }
    auth_settings = ['BearerToken']
    data, status, headers = garden_api_client.call_api(
        resource_path=resource_path,
        method="PATCH",
        auth_settings=auth_settings,
        header_params=header_params,
        body=patch,
        response_types_map={200: object})
    return data


def add_machine_type_to_cloudprofile(garden_api_client, profile_name: str, machine_type: dict) -> bool:
    """Append a machine type to the cloud profile's machineTypes list.

    Returns True if the type was added, False if it was already present.
    """
    cp = get_cloudprofile(garden_api_client, profile_name)
    existing = cp["spec"].get("machineTypes", [])
    for mt in existing:
        if mt["name"] == machine_type["name"]:
            logger.info(f"Machine type {machine_type['name']} already in cloud profile {profile_name}")
            return False
    patch = [{"op": "add", "path": "/spec/machineTypes/-", "value": machine_type}]
    patch_cloudprofile(garden_api_client, profile_name, patch)
    return True


def remove_machine_type_from_cloudprofile(garden_api_client, profile_name: str, machine_type_name: str):
    """Remove a machine type from the cloud profile by name (idempotent)."""
    cp = get_cloudprofile(garden_api_client, profile_name)
    existing = cp["spec"].get("machineTypes", [])
    idx = None
    for i, mt in enumerate(existing):
        if mt["name"] == machine_type_name:
            idx = i
            break
    if idx is None:
        logger.info(f"Machine type {machine_type_name} not in cloud profile {profile_name}, skipping")
        return
    patch = [{"op": "remove", "path": f"/spec/machineTypes/{idx}"}]
    patch_cloudprofile(garden_api_client, profile_name, patch)


def add_worker_pool_to_shoot(garden_api_client, project_namespace: str, shoot_name: str, worker_pool: dict):
    """Upsert a worker pool in the shoot's provider.workers list.

    If a pool with the same name already exists it is replaced in-place so that
    the spec always matches the caller's intent (idempotent).  If it does not
    exist it is appended.
    """
    shoot = get_shoot(garden_api_client, project_namespace, shoot_name)
    workers = shoot["spec"]["provider"].get("workers", [])
    resource_path = f"/apis/core.gardener.cloud/v1beta1/namespaces/{project_namespace}/shoots/{shoot_name}"
    header_params = {
        "Accept": "application/json, */*",
        "Content-Type": "application/json-patch+json",
    }
    auth_settings = ['BearerToken']
    for i, w in enumerate(workers):
        if w["name"] == worker_pool["name"]:
            logger.info(f"Worker pool {worker_pool['name']} already in shoot {shoot_name}, replacing in-place")
            patch = [{"op": "replace", "path": f"/spec/provider/workers/{i}", "value": worker_pool}]
            garden_api_client.call_api(
                resource_path=resource_path,
                method="PATCH",
                auth_settings=auth_settings,
                header_params=header_params,
                body=patch,
                response_types_map={200: object})
            return
    patch = [{"op": "add", "path": "/spec/provider/workers/-", "value": worker_pool}]
    garden_api_client.call_api(
        resource_path=resource_path,
        method="PATCH",
        auth_settings=auth_settings,
        header_params=header_params,
        body=patch,
        response_types_map={200: object})


def remove_worker_pool_from_shoot(garden_api_client, project_namespace: str, shoot_name: str, pool_name: str):
    """Remove a worker pool from the shoot's provider.workers list by name (idempotent)."""
    shoot = get_shoot(garden_api_client, project_namespace, shoot_name)
    workers = shoot["spec"]["provider"].get("workers", [])
    idx = None
    for i, w in enumerate(workers):
        if w["name"] == pool_name:
            idx = i
            break
    if idx is None:
        logger.info(f"Worker pool {pool_name} not in shoot {shoot_name}, skipping")
        return
    patch = [{"op": "remove", "path": f"/spec/provider/workers/{idx}"}]
    resource_path = f"/apis/core.gardener.cloud/v1beta1/namespaces/{project_namespace}/shoots/{shoot_name}"
    header_params = {
        "Accept": "application/json, */*",
        "Content-Type": "application/json-patch+json",
    }
    auth_settings = ['BearerToken']
    garden_api_client.call_api(
        resource_path=resource_path,
        method="PATCH",
        auth_settings=auth_settings,
        header_params=header_params,
        body=patch,
        response_types_map={200: object})


def get_daemonsets(shoot_api_client, namespace: str = "kube-system") -> list:
    apps_v1 = client.AppsV1Api(shoot_api_client)
    ds_list = apps_v1.list_namespaced_daemon_set(namespace=namespace)
    return ds_list.items


def wait_for_daemonsets(shoot_api_client, expected_names: list, namespace: str = "kube-system", timeout_seconds: int = 300):
    """Wait until all expected DaemonSet names exist in namespace."""
    logger.info(f"Waiting for DaemonSets: {expected_names}")
    deadline = time.time() + timeout_seconds
    while time.time() < deadline:
        ds_names = {ds.metadata.name for ds in get_daemonsets(shoot_api_client, namespace)}
        missing = [n for n in expected_names if n not in ds_names]
        if not missing:
            logger.info(f"All expected DaemonSets found: {expected_names}")
            return
        logger.info(f"Still waiting for DaemonSets: {missing}")
        time.sleep(10)
    raise Exception(f"Timed out waiting for DaemonSets: {expected_names}")


def wait_for_daemonsets_absent(shoot_api_client, absent_names: list, namespace: str = "kube-system", timeout_seconds: int = 300):
    """Wait until all listed DaemonSet names are absent from namespace."""
    logger.info(f"Waiting for DaemonSets to disappear: {absent_names}")
    deadline = time.time() + timeout_seconds
    while time.time() < deadline:
        ds_names = {ds.metadata.name for ds in get_daemonsets(shoot_api_client, namespace)}
        still_present = [n for n in absent_names if n in ds_names]
        if not still_present:
            logger.info(f"DaemonSets no longer present: {absent_names}")
            return
        logger.info(f"Still present: {still_present}")
        time.sleep(10)
    raise Exception(f"Timed out waiting for DaemonSets to disappear: {absent_names}")


def get_daemonset_resources(shoot_api_client, ds_name: str, namespace: str = "kube-system") -> dict:
    """Return the resources dict from the falco container in a DaemonSet."""
    apps_v1 = client.AppsV1Api(shoot_api_client)
    ds = apps_v1.read_namespaced_daemon_set(name=ds_name, namespace=namespace)
    for container in ds.spec.template.spec.containers:
        if container.name == "falco":
            if container.resources:
                result = {}
                if container.resources.requests:
                    result["requests"] = {k: str(v) for k, v in container.resources.requests.items()}
                if container.resources.limits:
                    result["limits"] = {k: str(v) for k, v in container.resources.limits.items()}
                return result
    return {}


def get_daemonset_node_selector(shoot_api_client, ds_name: str, namespace: str = "kube-system") -> dict:
    """Return the nodeSelector of a DaemonSet's pod template, or {} if absent."""
    apps_v1 = client.AppsV1Api(shoot_api_client)
    ds = apps_v1.read_namespaced_daemon_set(name=ds_name, namespace=namespace)
    ns = ds.spec.template.spec.node_selector
    return dict(ns) if ns else {}


def get_daemonset_affinity(shoot_api_client, ds_name: str, namespace: str = "kube-system"):
    """Return the affinity object of a DaemonSet's pod template, or None."""
    apps_v1 = client.AppsV1Api(shoot_api_client)
    ds = apps_v1.read_namespaced_daemon_set(name=ds_name, namespace=namespace)
    return ds.spec.template.spec.affinity


def get_shoot_cloud_profile_name(garden_api_client, project_namespace: str, shoot_name: str) -> str:
    """Return the cloud profile name referenced by the shoot."""
    shoot = get_shoot(garden_api_client, project_namespace, shoot_name)
    # Gardener shoot spec has either .spec.cloudProfile.name (newer) or .spec.cloudProfileName (older)
    cp = shoot.get("spec", {}).get("cloudProfile")
    if cp and isinstance(cp, dict):
        return cp.get("name", "")
    return shoot.get("spec", {}).get("cloudProfileName", "")


def get_shoot_conditions(garden_api_client, project_namespace: str, shoot_name: str) -> dict:
    """Return shoot conditions as a dict keyed by condition type."""
    shoot = get_shoot(garden_api_client, project_namespace, shoot_name)
    conditions = shoot.get("status", {}).get("conditions", [])
    return {c["type"]: c for c in conditions}


def assert_shoot_system_components_healthy(garden_api_client, project_namespace: str, shoot_name: str):
    """Assert that the shoot's SystemComponentsHealthy condition is True.

    This verifies the extension-side health check: the custom Falco health check
    (pod label selector scan) reported no errors, so Gardener's shoot controller
    set SystemComponentsHealthy=True on the Extension resource, which propagated
    to the shoot condition.
    """
    conditions = get_shoot_conditions(garden_api_client, project_namespace, shoot_name)
    cond = conditions.get("SystemComponentsHealthy")
    assert cond is not None, "SystemComponentsHealthy condition not found on shoot"
    assert cond["status"] == "True", (
        f"SystemComponentsHealthy is not True: status={cond['status']}, "
        f"message={cond.get('message', '')}"
    )


def wait_for_shoot_system_components_healthy(
        garden_api_client, project_namespace: str, shoot_name: str,
        timeout_seconds: int = 180):
    """Poll until SystemComponentsHealthy==True or timeout."""
    logger.info("Waiting for SystemComponentsHealthy=True")
    deadline = time.time() + timeout_seconds
    while time.time() < deadline:
        conditions = get_shoot_conditions(garden_api_client, project_namespace, shoot_name)
        cond = conditions.get("SystemComponentsHealthy")
        if cond and cond["status"] == "True":
            logger.info("SystemComponentsHealthy=True")
            return
        msg = cond.get("message", "(no message)") if cond else "(condition absent)"
        logger.info(f"SystemComponentsHealthy not yet True: {msg}")
        time.sleep(10)
    raise Exception(
        f"SystemComponentsHealthy did not become True within {timeout_seconds}s"
    )


# ---------------------------------------------------------------------------
# Seed-class ("Falco on non-Gardener-managed seeds / soils") helpers
# ---------------------------------------------------------------------------
#
# A non-Gardener-managed seed (a "soil") runs the Falco extension as a
# seed-class Extension rather than a shoot-class one.  In the local dev setup
# the runtime/seed cluster stands in for such a soil: the Seed object lives on
# the virtual garden, while the Falco workloads land in the `falco` namespace
# on the seed cluster itself.
#
# Unlike shoot-class deployment there is no admission webhook for seed-class
# extensions, and `logging` is not an allowed seed destination — use
# `opensearch` (or stdout/custom/splunk/central).

falco_seed_namespace = "falco"


def get_seed(garden_api_client, seed_name: str) -> dict:
    """Read a cluster-scoped Seed object from the (virtual) garden."""
    resource_path = f"/apis/core.gardener.cloud/v1beta1/seeds/{seed_name}"
    header_params = {"Accept": "application/json, */*"}
    data, status, headers = api_request(
        garden_api_client,
        method="GET",
        resource_path=resource_path,
        header_params=header_params)
    return data


def patch_seed(garden_api_client, seed_name: str, patch: list):
    """Apply a JSON-patch (list of ops) to a Seed object."""
    resource_path = f"/apis/core.gardener.cloud/v1beta1/seeds/{seed_name}"
    header_params = {
        "Accept": "application/json, */*",
        "Content-Type": "application/json-patch+json",
    }
    data, status, headers = api_request(
        garden_api_client,
        method="PATCH",
        resource_path=resource_path,
        header_params=header_params,
        body=patch)
    return data


def create_secret(api_client, namespace: str, name: str, string_data: dict):
    """Create (or replace) an Opaque secret with stringData in a namespace.

    Idempotent: if the secret already exists it is deleted and recreated so the
    data always matches the caller's intent.
    """
    cv1 = client.CoreV1Api(api_client)
    body = client.V1Secret(
        metadata=client.V1ObjectMeta(name=name, namespace=namespace),
        string_data=string_data,
        type="Opaque",
    )
    try:
        cv1.create_namespaced_secret(namespace=namespace, body=body)
        logger.info(f"Created secret {namespace}/{name}")
    except ApiException as e:
        if e.status == 409:
            cv1.delete_namespaced_secret(namespace=namespace, name=name)
            cv1.create_namespaced_secret(namespace=namespace, body=body)
            logger.info(f"Replaced existing secret {namespace}/{name}")
        else:
            raise


def delete_secret(api_client, namespace: str, name: str):
    """Delete a secret, ignoring NotFound."""
    cv1 = client.CoreV1Api(api_client)
    try:
        cv1.delete_namespaced_secret(namespace=namespace, name=name)
        logger.info(f"Deleted secret {namespace}/{name}")
    except ApiException as e:
        if e.status != 404:
            raise


def _seed_falco_extension_index(seed: dict) -> int:
    """Return the index of the shoot-falco-service extension in the Seed spec, or -1."""
    for i, ext in enumerate(seed.get("spec", {}).get("extensions", []) or []):
        if ext.get("type") == "shoot-falco-service":
            return i
    return -1


def add_resource_ref_to_seed(garden_api_client, seed_name: str, ref_name: str,
                             kind: str, object_name: str, api_version: str = "v1"):
    """Ensure spec.resources on the Seed maps ref_name -> the given object.

    Idempotent: replaces an existing entry of the same name, otherwise appends.
    Creates the resources list if absent.
    """
    seed = get_seed(garden_api_client, seed_name)
    resources = seed.get("spec", {}).get("resources", []) or []
    entry = {
        "name": ref_name,
        "resourceRef": {"apiVersion": api_version, "kind": kind, "name": object_name},
    }
    for i, r in enumerate(resources):
        if r.get("name") == ref_name:
            patch = [{"op": "replace", "path": f"/spec/resources/{i}", "value": entry}]
            patch_seed(garden_api_client, seed_name, patch)
            return
    if resources:
        patch = [{"op": "add", "path": "/spec/resources/-", "value": entry}]
    else:
        patch = [{"op": "add", "path": "/spec/resources", "value": [entry]}]
    patch_seed(garden_api_client, seed_name, patch)


def remove_resource_ref_from_seed(garden_api_client, seed_name: str, ref_name: str):
    """Remove a spec.resources entry from the Seed by name (idempotent)."""
    seed = get_seed(garden_api_client, seed_name)
    resources = seed.get("spec", {}).get("resources", []) or []
    for i, r in enumerate(resources):
        if r.get("name") == ref_name:
            patch = [{"op": "remove", "path": f"/spec/resources/{i}"}]
            patch_seed(garden_api_client, seed_name, patch)
            return


def add_falco_to_seed(garden_api_client, seed_name: str, falco_version: str,
                      destinations: list):
    """Add (or replace) the shoot-falco-service extension on the Seed object.

    `destinations` is a list of destination dicts, e.g.
    [{"name": "opensearch", "resourceSecretName": "opensearch-config"}].
    Only seed-allowed destinations are valid (not `logging`).
    """
    provider_config = {
        "apiVersion": "falco.extensions.gardener.cloud/v1alpha1",
        "kind": "FalcoServiceConfig",
        "falcoVersion": falco_version,
        "destinations": destinations,
    }
    ext = {"type": "shoot-falco-service", "providerConfig": provider_config}
    seed = get_seed(garden_api_client, seed_name)
    idx = _seed_falco_extension_index(seed)
    extensions = seed.get("spec", {}).get("extensions", []) or []
    if idx >= 0:
        patch = [{"op": "replace", "path": f"/spec/extensions/{idx}", "value": ext}]
    elif extensions:
        patch = [{"op": "add", "path": "/spec/extensions/-", "value": ext}]
    else:
        patch = [{"op": "add", "path": "/spec/extensions", "value": [ext]}]
    patch_seed(garden_api_client, seed_name, patch)
    logger.info(f"Added shoot-falco-service extension to seed {seed_name} (version {falco_version})")


def remove_falco_from_seed(garden_api_client, seed_name: str):
    """Remove the shoot-falco-service extension from the Seed object (idempotent)."""
    seed = get_seed(garden_api_client, seed_name)
    idx = _seed_falco_extension_index(seed)
    if idx < 0:
        logger.info(f"shoot-falco-service extension not present on seed {seed_name}, skipping")
        return
    patch = [{"op": "remove", "path": f"/spec/extensions/{idx}"}]
    patch_seed(garden_api_client, seed_name, patch)
    logger.info(f"Removed shoot-falco-service extension from seed {seed_name}")


def wait_for_namespace(api_client, namespace: str, timeout_seconds: int = 180):
    """Wait until a namespace exists."""
    logger.info(f"Waiting for namespace {namespace} to appear")
    cv1 = client.CoreV1Api(api_client)
    deadline = time.time() + timeout_seconds
    while time.time() < deadline:
        try:
            cv1.read_namespace(name=namespace)
            logger.info(f"Namespace {namespace} present")
            return
        except ApiException as e:
            if e.status != 404:
                raise
        time.sleep(5)
    raise Exception(f"Timed out waiting for namespace {namespace}")


def wait_for_namespace_absent(api_client, namespace: str, timeout_seconds: int = 180):
    """Wait until a namespace no longer exists (NotFound)."""
    logger.info(f"Waiting for namespace {namespace} to be deleted")
    cv1 = client.CoreV1Api(api_client)
    deadline = time.time() + timeout_seconds
    while time.time() < deadline:
        try:
            cv1.read_namespace(name=namespace)
        except ApiException as e:
            if e.status == 404:
                logger.info(f"Namespace {namespace} deleted")
                return
            raise
        time.sleep(5)
    raise Exception(f"Timed out waiting for namespace {namespace} to be deleted")


def wait_for_deployment_available(api_client, namespace: str, name: str,
                                  timeout_seconds: int = 300):
    """Wait until a Deployment reports at least one available replica."""
    logger.info(f"Waiting for deployment {namespace}/{name} to become available")
    apps_v1 = client.AppsV1Api(api_client)
    deadline = time.time() + timeout_seconds
    while time.time() < deadline:
        try:
            dep = apps_v1.read_namespaced_deployment(name=name, namespace=namespace)
            available = (dep.status.available_replicas or 0) if dep.status else 0
            if available >= 1:
                logger.info(f"Deployment {namespace}/{name} available ({available} replicas)")
                return
            logger.info(f"Deployment {namespace}/{name} not yet available ({available} replicas)")
        except ApiException as e:
            if e.status != 404:
                raise
            logger.info(f"Deployment {namespace}/{name} not found yet")
        time.sleep(10)
    raise Exception(f"Timed out waiting for deployment {namespace}/{name}")


def wait_for_daemonset_ready(api_client, namespace: str, name: str,
                             timeout_seconds: int = 300):
    """Wait until a DaemonSet has desired>0 and all desired pods are ready."""
    logger.info(f"Waiting for daemonset {namespace}/{name} to become ready")
    apps_v1 = client.AppsV1Api(api_client)
    deadline = time.time() + timeout_seconds
    while time.time() < deadline:
        try:
            ds = apps_v1.read_namespaced_daemon_set(name=name, namespace=namespace)
            desired = ds.status.desired_number_scheduled or 0
            ready = ds.status.number_ready or 0
            if desired > 0 and ready >= desired:
                logger.info(f"DaemonSet {namespace}/{name} ready ({ready}/{desired})")
                return
            logger.info(f"DaemonSet {namespace}/{name} not ready yet ({ready}/{desired})")
        except ApiException as e:
            if e.status != 404:
                raise
            logger.info(f"DaemonSet {namespace}/{name} not found yet")
        time.sleep(10)
    raise Exception(f"Timed out waiting for daemonset {namespace}/{name}")


def run_event_generator_in_namespace(api_client, namespace: str = "default",
                                     pod_name: str = "falco-event-generator"):
    """Run the Falco event generator as a one-shot pod in the given namespace.

    Returns nothing; the generated syscalls are what Falco detects.  Use
    delete_pod() to clean up afterwards.
    """
    cv1 = client.CoreV1Api(api_client)
    pod_spec = {
        "kind": "Pod",
        "apiVersion": "v1",
        "metadata": {"name": pod_name},
        "spec": {
            "containers": [{
                "name": pod_name,
                "image": "falcosecurity/event-generator:latest",
                # Run the full syscall action set in a loop: this fires many rules
                # ("Clear Log Activities", "Find AWS Credentials", etc.) within seconds,
                # which is far more reliable than a single action like syscall.Ptrace.
                "args": ["run", "--loop"],
                "resources": {},
            }],
            "restartPolicy": "Always",
            "dnsPolicy": "ClusterFirst",
        },
    }
    try:
        cv1.create_namespaced_pod(namespace, pod_spec)
    except ApiException as e:
        if e.status == 409:
            cv1.delete_namespaced_pod(namespace=namespace, name=pod_name)
            time.sleep(3)
            cv1.create_namespaced_pod(namespace, pod_spec)
        else:
            raise
    logger.info(f"Created event generator pod {namespace}/{pod_name}")
    if not pod_running(api_client, namespace, pod_name):
        raise Exception("Event generator pod is not running")


def delete_pod(api_client, namespace: str, pod_name: str):
    """Delete a pod, ignoring NotFound."""
    cv1 = client.CoreV1Api(api_client)
    try:
        cv1.delete_namespaced_pod(namespace=namespace, name=pod_name)
        logger.info(f"Deleted pod {namespace}/{pod_name}")
    except ApiException as e:
        if e.status != 404:
            raise


def wait_for_falco_detecting(api_client, namespace: str, timeout_seconds: int = 180) -> bool:
    """Wait until Falco has attached its driver and started reading syscalls.

    A DaemonSet reporting Ready does NOT mean Falco is already detecting: the modern
    BPF probe is attached a few seconds later, and only then are events generated in the
    meantime observed. We poll the Falco pod logs for the "Opening 'syscall' source" /
    "Starting health webserver" markers that indicate the engine is live, so callers do
    not run the event generator into a probe that is not attached yet.
    """
    logger.info(f"Waiting for Falco to start detecting in {namespace}")
    markers = ("opening 'syscall' source", "starting internal webserver", "starting health webserver")
    deadline = time.time() + timeout_seconds
    while time.time() < deadline:
        logs = pod_logs_from_label_selector(api_client, namespace, falco_pod_label_selector)
        for _, text in logs.items():
            low = (text or "").lower()
            if any(m in low for m in markers):
                logger.info("Falco engine is live (syscall source opened)")
                return True
        time.sleep(5)
    logger.info("Timed out waiting for Falco to start detecting (continuing anyway)")
    return False


def falcosidekick_received_event(api_client, namespace: str,
                                 timeout_seconds: int = 240) -> bool:
    """Poll the falcosidekick logs for evidence that it received a Falco event.

    falcosidekick logs `Falco's payload :` (debug) when it receives an event from Falco.
    Returns True as soon as that marker appears in any falcosidekick pod's logs within the
    timeout.

    Note on timing: Falco needs a short warmup after its DaemonSet reports Ready before the
    BPF probe is attached and events are detected. Callers should keep a looping event
    generator running for the whole window, and this poll uses a generous default timeout so
    the warmup does not cause a spurious failure.
    """
    logger.info(f"Checking falcosidekick logs in {namespace} for received events")
    deadline = time.time() + timeout_seconds
    # falcosidekick logs "Falco's payload :" (debug) when it receives an event. We match on
    # "payload :" rather than the full phrase because the Kubernetes client returns the log with
    # the apostrophe in "Falco's" backslash-escaped ("Falco\'s"), which would defeat a match on
    # the literal "falco's payload".
    marker = "payload :"
    while time.time() < deadline:
        logs = pod_logs_from_label_selector(
            api_client, namespace, falcosidekick_pod_label_selector)
        for pod_name, text in logs.items():
            if marker in (text or "").lower():
                logger.info(f"falcosidekick {pod_name} received a Falco event")
                return True
        time.sleep(10)
    return False
