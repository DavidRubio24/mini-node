#!/usr/bin/env python3
"""Post-installation TLS and CA trust configuration for private/internal mini-node domains.

Run this script AFTER `install.py` completes to configure every internal cluster
component that communicates over HTTPS with `<public_domain>` (hairpin OIDC/API calls):

1. `kube-apiserver` OIDC CA trust: Copies `ca.crt` into the Minikube control plane
   and passes `--oidc-ca-file=/var/lib/minikube/certs/oidc-ca.crt` (or updates
   `AuthenticationConfiguration` when `--authentication-config` is used) so
   Kubernetes validates OIDC tokens issued by Keycloak (required by Kubeapps).
2. CoreDNS internal resolution: Consolidates `hosts` directives in the `coredns`
   ConfigMap into a single block so pods resolve `<public_domain>`,
   `auth.<public_domain>`, and `harbor.<public_domain>` directly to the cluster
   Ingress IP without breaking existing entries such as `host.minikube.internal`.
3. Ingress TLS certificates: Strips `cert-manager.io/cluster-issuer` annotations
   (preventing failed ACME HTTP-01 challenges), deletes stale cert-manager
   `Certificate`/`Order` objects for those secrets, and populates all referenced
   TLS Secrets across every namespace with the local wildcard certificate.
4. Python/Go/Node.js workload CA trust: Mounts the `mininode-ca` ConfigMap and
   sets `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, and `NODE_EXTRA_CA_CERTS` on
   `kubeapps` (including `kubeapps-internal-kubeappsapis` and
   `kubeapps-internal-apprepository-controller`), `dataset-service`, `orthanc`
   (including `orthanc-auth-service` and `orthanc-wrapper`), `dsws-operator`,
   `jobman-service`, and `fem-client` (when deployed), using a CA SHA-256
   annotation to trigger rolling restarts whenever `ca.crt` changes.
5. Kubeapps asset sync trust: Patches `AppRepository` (`spec.syncJobPodTemplate`)
   and its generated `CronJob` in `kubeapps` so Helm chart synchronization trusts
   the private Root CA across controller reconciliations.
6. Java `cacerts` trust (Guacamole): Injects an `initContainer` using `keytool`
   on `guacamole-guacamole` (skipping `guacd`) to import `mininode-ca` into a
   writable copy of the JVM `cacerts` keystore mounted at both Java 8 (`jre/`)
   and Java 11+ paths.
7. Asynchronous user-provisioning job templates: Waits for `dataset-service-backend`
   to roll out, then patches `/var/on-event-jobs/*.yaml` on the `dataset-service`
   PVC so spawned user creation/deletion `Job` pods mount `mininode-ca` when
   calling Keycloak over HTTPS.

Usage:
    python3 post_install_tls.py
    python3 post_install_tls.py --config config.private.yaml --mode minikube
"""

import argparse
import base64
import copy
import hashlib
import json
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
import yaml
from pre_install_tls import REPO_DIR, detect_minikube, ensure_pki, get_cluster_ip, load_config, run

# Deployments using OpenSSL, Go crypto/x509, Python ssl/requests/urllib3, or Node.js
# that honor SSL_CERT_FILE, REQUESTS_CA_BUNDLE, and NODE_EXTRA_CA_CERTS.
ENV_CA_WORKLOADS = {
    "kubeapps": [
        "kubeapps",
        "kubeapps-internal-kubeops",
        "kubeapps-internal-kubeappsapis",
        "kubeapps-internal-apprepository-controller",
    ],
    "dataset-service": [
        "dataset-service-backend",
    ],
    "orthanc": [
        "orthanc",
        "orthanc-wrapper",
        "orthanc-auth-service",
    ],
    "dsws-operator": [
        "dsws-operator-chaimeleon-operator",
    ],
    "jobman-service": [
        "jobman-service-deployment",
    ],
    "eucaim-fed-computation": [
        "fem-client",
    ],
}

CA_MOUNT_PATH = "/etc/ssl/certs/mininode-ca.crt"
CA_BUNDLE_MOUNT_PATH = "/etc/ssl/certs/mininode-ca-bundle.crt"
CA_HASH_ANNOTATION = "mini-node.io/ca-sha256"
OIDC_CA_HASH_ANNOTATION = "mini-node.io/oidc-ca-sha256"
SYSTEM_CA_BUNDLE_CANDIDATES = (
    Path("/etc/ssl/certs/ca-certificates.crt"),
    Path("/etc/pki/tls/certs/ca-bundle.crt"),
)

KUBECTL_PREFIX = ["kubectl"]


def configure_kubectl_prefix(is_minikube: bool) -> None:
    """Use `kubectl` if installed, or fall back to `minikube kubectl --` in Minikube mode."""
    global KUBECTL_PREFIX
    if shutil.which("kubectl"):
        KUBECTL_PREFIX = ["kubectl"]
    elif is_minikube:
        KUBECTL_PREFIX = ["minikube", "kubectl", "--"]
    else:
        KUBECTL_PREFIX = ["kubectl"]


def run_kubectl(arguments: list[str], input_text: str | None = None, check: bool = True) -> subprocess.CompletedProcess:
    """Execute a kubectl command using the active cluster CLI prefix."""
    return run(KUBECTL_PREFIX + arguments, input_text=input_text, check=check)


def namespace_exists(namespace: str) -> bool:
    """Return True if the given Kubernetes namespace exists."""
    return run_kubectl(["get", "namespace", namespace], check=False).returncode == 0


def prepare_manifest_for_apply(resource: dict) -> dict:
    """Return a copy of a Kubernetes object without server-managed metadata or status."""
    cleaned_resource = copy.deepcopy(resource)
    cleaned_resource.pop("status", None)
    metadata = cleaned_resource.get("metadata")
    if isinstance(metadata, dict):
        for managed_field in (
            "resourceVersion",
            "uid",
            "generation",
            "creationTimestamp",
            "managedFields",
        ):
            metadata.pop(managed_field, None)
    return cleaned_resource


def build_ca_bundle(ca_certificate_path: Path) -> str:
    """Combine the host system CA bundle with `ca.crt` so both public and private CAs are trusted."""
    ca_certificate_text = ca_certificate_path.read_text(encoding="utf-8").strip()
    for candidate_path in SYSTEM_CA_BUNDLE_CANDIDATES:
        if candidate_path.is_file():
            system_bundle_text = candidate_path.read_text(encoding="utf-8", errors="ignore").strip()
            if ca_certificate_text in system_bundle_text:
                return f"{system_bundle_text}\n"
            return f"{system_bundle_text}\n{ca_certificate_text}\n"
    return f"{ca_certificate_text}\n"


def set_pod_template_ca_annotation(pod_template: dict, ca_sha256: str) -> None:
    """Record the active Root CA SHA-256 on a PodTemplateSpec to trigger rollouts on renewal."""
    metadata = pod_template.setdefault("metadata", {})
    annotations = metadata.setdefault("annotations", {})
    annotations[CA_HASH_ANNOTATION] = ca_sha256


def configure_minikube_apiserver_oidc_ca(ca_certificate_path: Path, ca_sha256: str) -> None:
    """Configure OIDC CA trust on Minikube's `kube-apiserver` static pod manifest."""
    print("[INFO] Configuring Kubernetes API server OIDC CA trust...", flush=True)
    remote_ca_path = "/var/lib/minikube/certs/oidc-ca.crt"
    # minikube cp certs.private/ca.crt /var/lib/minikube/certs/oidc-ca.crt
    run(["minikube", "cp", str(ca_certificate_path), remote_ca_path])

    manifest_result = run(
        ["minikube", "ssh", "sudo cat /etc/kubernetes/manifests/kube-apiserver.yaml"],
        check=False,
    )
    if manifest_result.returncode != 0 or not manifest_result.stdout.strip():
        print("[WARN] Could not read kube-apiserver manifest inside Minikube.", flush=True)
        return

    manifest = yaml.safe_load(manifest_result.stdout)
    original_manifest = copy.deepcopy(manifest)

    containers = manifest.get("spec", {}).get("containers", [])
    if not containers:
        return
    command_list = containers[0].get("command", [])

    authentication_config_flag = next(
        (argument for argument in command_list if str(argument).startswith("--authentication-config=")),
        None,
    )
    if authentication_config_flag:
        # K8s 1.33+ structured AuthenticationConfiguration cannot be combined with --oidc-* flags.
        authentication_config_path = str(authentication_config_flag).split("=", 1)[1]
        authentication_config_result = run(
            ["minikube", "ssh", f"sudo cat {authentication_config_path}"],
            check=False,
        )
        if authentication_config_result.returncode == 0 and authentication_config_result.stdout.strip():
            authentication_config = yaml.safe_load(authentication_config_result.stdout) or {}
            ca_text = ca_certificate_path.read_text(encoding="utf-8")
            authentication_changed = False
            for jwt_entry in authentication_config.get("jwt", []):
                issuer = jwt_entry.setdefault("issuer", {})
                if issuer.get("certificateAuthority") != ca_text:
                    issuer["certificateAuthority"] = ca_text
                    authentication_changed = True
            if authentication_changed:
                with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False, encoding="utf-8") as temporary_file:
                    yaml.safe_dump(authentication_config, temporary_file, sort_keys=False)
                    temporary_path = temporary_file.name
                try:
                    run(["minikube", "cp", temporary_path, "/tmp/auth-config.yaml.mininode"])
                    run(["minikube", "ssh", f"sudo mv /tmp/auth-config.yaml.mininode {authentication_config_path}"])
                finally:
                    Path(temporary_path).unlink(missing_ok=True)
    else:
        has_oidc_issuer = any(str(argument).startswith("--oidc-issuer-url=") for argument in command_list)
        has_oidc_ca_file = any(str(argument).startswith("--oidc-ca-file=") for argument in command_list)
        if has_oidc_issuer and not has_oidc_ca_file:
            issuer_index = next(
                index for index, argument in enumerate(command_list)
                if str(argument).startswith("--oidc-issuer-url=")
            )
            command_list.insert(issuer_index, f"--oidc-ca-file={remote_ca_path}")

    metadata = manifest.setdefault("metadata", {})
    annotations = metadata.setdefault("annotations", {})
    annotations[OIDC_CA_HASH_ANNOTATION] = ca_sha256

    if manifest == original_manifest:
        return

    with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False, encoding="utf-8") as temporary_file:
        yaml.safe_dump(manifest, temporary_file, sort_keys=False)
        local_manifest_path = temporary_file.name

    try:
        run(["minikube", "cp", local_manifest_path, "/tmp/kube-apiserver.yaml.mininode"])
        run([
            "minikube", "ssh",
            "sudo mv /tmp/kube-apiserver.yaml.mininode /etc/kubernetes/manifests/kube-apiserver.yaml && "
            "sudo chmod 600 /etc/kubernetes/manifests/kube-apiserver.yaml && "
            "sudo chown root:root /etc/kubernetes/manifests/kube-apiserver.yaml",
        ])
    finally:
        Path(local_manifest_path).unlink(missing_ok=True)

    # Give kubelet a moment to notice the static manifest update before polling readiness.
    time.sleep(3)
    for _ in range(45):
        ready_result = run_kubectl(["get", "--raw", "/readyz"], check=False)
        pod_hash_result = run_kubectl(
            [
                "get", "pod", "-n", "kube-system", "-l", "component=kube-apiserver",
                "-o", "jsonpath={.items[0].metadata.annotations.mini-node\\.io/oidc-ca-sha256}",
            ],
            check=False,
        )
        if ready_result.returncode == 0 and pod_hash_result.stdout.strip() == ca_sha256:
            return
        time.sleep(2)


def configure_coredns_hosts(cluster_ip: str, domain: str) -> None:
    """Ensure CoreDNS has exactly one `hosts` block mapping `domain` and subdomains to `cluster_ip`."""
    print("[INFO] Configuring in-cluster DNS...", flush=True)
    command_result = run_kubectl(["get", "configmap", "coredns", "-n", "kube-system", "-o", "json"], check=False)
    if command_result.returncode != 0:
        return
    config_map = json.loads(command_result.stdout)
    original_corefile = config_map.get("data", {}).get("Corefile", "")
    corefile = original_corefile

    managed_hostnames = {domain, f"auth.{domain}", f"harbor.{domain}"}
    existing_entries = []
    host_blocks = list(re.finditer(r"(?ms)^\s*hosts\s*\{.*?^\s*\}\n?", corefile))

    for block in host_blocks:
        for line in block.group(0).splitlines()[1:-1]:
            entry = line.strip()
            if not entry or entry == "fallthrough":
                continue
            parts = entry.split()
            if len(parts) >= 2 and any(hostname in managed_hostnames for hostname in parts[1:]):
                continue
            if entry not in existing_entries:
                existing_entries.append(entry)

    for hostname in (domain, f"auth.{domain}", f"harbor.{domain}"):
        entry = f"{cluster_ip} {hostname}"
        if entry not in existing_entries:
            existing_entries.append(entry)

    unified_hosts_block = (
        "    hosts {\n"
        + "".join(f"        {entry}\n" for entry in existing_entries)
        + "        fallthrough\n"
        + "    }\n"
    )

    for block in reversed(host_blocks):
        corefile = corefile[:block.start()] + corefile[block.end():]

    kubernetes_match = re.search(r"(?m)^([ \t]*)kubernetes\b", corefile)
    if kubernetes_match:
        insert_index = kubernetes_match.start()
        corefile = corefile[:insert_index] + unified_hosts_block + corefile[insert_index:]
    else:
        ready_match = re.search(r"(?m)^([ \t]*ready\r?\n)", corefile)
        if ready_match:
            insert_index = ready_match.end()
            corefile = corefile[:insert_index] + unified_hosts_block + corefile[insert_index:]
        else:
            print("[WARN] Could not find insertion point in CoreDNS Corefile.", flush=True)
            return

    if corefile == original_corefile:
        return

    config_map["data"]["Corefile"] = corefile
    # kubectl apply -f - < coredns-configmap.json
    run_kubectl(["apply", "-f", "-"], input_text=json.dumps(prepare_manifest_for_apply(config_map)))
    run_kubectl(["rollout", "restart", "deployment/coredns", "-n", "kube-system"], check=False)
    run_kubectl(["rollout", "status", "deployment/coredns", "-n", "kube-system", "--timeout=120s"], check=False)


def cleanup_cert_manager_resources(namespace: str, secret_names: set[str], domain: str) -> None:
    """Remove failed/managed cert-manager Certificate, Request, Order, and Challenge objects."""
    target_domains = {domain, f"*.{domain}"}

    certificates_result = run_kubectl(["get", "certificate.cert-manager.io", "-n", namespace, "-o", "json"], check=False)
    if certificates_result.returncode != 0:
        return

    matched_certificate_names = set()
    for certificate in json.loads(certificates_result.stdout).get("items", []):
        spec = certificate.get("spec", {})
        certificate_name = certificate.get("metadata", {}).get("name", "")
        certificate_secret = spec.get("secretName", "")
        certificate_domains = set(spec.get("dnsNames", []))
        if certificate_secret in secret_names or bool(certificate_domains & target_domains):
            matched_certificate_names.add(certificate_name)
            run_kubectl(
                ["delete", "certificate.cert-manager.io", certificate_name, "-n", namespace, "--ignore-not-found=true"],
                check=False,
            )

    if not matched_certificate_names:
        return

    for resource_kind in (
        "certificaterequest.cert-manager.io",
        "order.acme.cert-manager.io",
        "challenge.acme.cert-manager.io",
    ):
        resource_result = run_kubectl(["get", resource_kind, "-n", namespace, "-o", "json"], check=False)
        if resource_result.returncode != 0:
            continue
        for item in json.loads(resource_result.stdout).get("items", []):
            item_name = item.get("metadata", {}).get("name", "")
            if any(item_name.startswith(certificate_name) for certificate_name in matched_certificate_names):
                run_kubectl(
                    ["delete", resource_kind, item_name, "-n", namespace, "--ignore-not-found=true"],
                    check=False,
                )


def apply_tls_secrets_and_ingresses(tls_certificate_path: Path, tls_private_key_path: Path, domain: str) -> None:
    """Replace `cert-manager` issuers with the local wildcard TLS Secret across all namespaces."""
    print("[INFO] Updating ingress TLS secrets...", flush=True)
    certificate_base64 = base64.b64encode(tls_certificate_path.read_bytes()).decode("ascii")
    private_key_base64 = base64.b64encode(tls_private_key_path.read_bytes()).decode("ascii")

    namespaces_result = run_kubectl(["get", "namespaces", "-o", "json"])
    namespaces = [item["metadata"]["name"] for item in json.loads(namespaces_result.stdout).get("items", [])]

    for namespace in namespaces:
        ingress_result = run_kubectl(["get", "ingress", "-n", namespace, "-o", "json"], check=False)
        if ingress_result.returncode != 0:
            continue
        ingresses = json.loads(ingress_result.stdout).get("items", [])
        if not ingresses:
            continue

        # Collect all TLS secret names referenced by Ingress resources in this namespace.
        secret_names = {"mininode-tls"}
        for ingress in ingresses:
            for tls_entry in ingress.get("spec", {}).get("tls", []):
                if tls_entry.get("secretName"):
                    secret_names.add(tls_entry["secretName"])

            # Remove cert-manager annotation so cert-manager does not overwrite the secret.
            annotations = ingress.get("metadata", {}).get("annotations", {})
            if "cert-manager.io/cluster-issuer" in annotations:
                annotations.pop("cert-manager.io/cluster-issuer", None)
                ingress["metadata"]["annotations"] = annotations
                # Shell equivalent: kubectl apply -f - < ingress.json
                run_kubectl(["apply", "-f", "-"], input_text=json.dumps(prepare_manifest_for_apply(ingress)), check=False)

        # Delete stale cert-manager Certificate/Order CRs before writing the TLS Secrets.
        cleanup_cert_manager_resources(namespace, secret_names, domain)

        for secret_name in secret_names:
            secret_object = {
                "apiVersion": "v1",
                "kind": "Secret",
                "metadata": {"name": secret_name, "namespace": namespace},
                "type": "kubernetes.io/tls",
                "data": {"tls.crt": certificate_base64, "tls.key": private_key_base64},
            }
            # Shell equivalent: kubectl apply -f - < tls-secret.json
            run_kubectl(["apply", "-f", "-"], input_text=json.dumps(secret_object), check=False)


def ensure_ca_configmap(namespace: str, ca_certificate_path: Path) -> None:
    """Create or update the `mininode-ca` ConfigMap with both `ca.crt` and `ca-bundle.crt`."""
    print(f"[INFO] Installing CA trust in namespace {namespace}...", flush=True)
    config_map_object = {
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {"name": "mininode-ca", "namespace": namespace},
        "data": {
            "ca.crt": ca_certificate_path.read_text(encoding="utf-8"),
            "ca-bundle.crt": build_ca_bundle(ca_certificate_path),
        },
    }
    run_kubectl(["apply", "-f", "-"], input_text=json.dumps(config_map_object), check=False)


def patch_deployment_env_ca(namespace: str, deployment_name: str, ca_sha256: str) -> bool:
    """Mount `mininode-ca` and set CA trust env variables on a Deployment; return True if updated."""
    command_result = run_kubectl(["get", "deployment", deployment_name, "-n", namespace, "-o", "json"], check=False)
    if command_result.returncode != 0:
        return False

    deployment = json.loads(command_result.stdout)
    original_deployment = copy.deepcopy(deployment)
    pod_template = deployment["spec"]["template"]
    pod_spec = pod_template["spec"]

    inject_ca_into_pod_spec(pod_spec)
    set_pod_template_ca_annotation(pod_template, ca_sha256)

    if deployment == original_deployment:
        return False

    apply_result = run_kubectl(
        ["apply", "-f", "-"],
        input_text=json.dumps(prepare_manifest_for_apply(deployment)),
        check=False,
    )
    if apply_result.returncode != 0:
        print(f"[WARN] Failed to update {namespace}/{deployment_name}: {apply_result.stderr.strip()}", flush=True)
        return False
    return True


def patch_guacamole_java_ca(ca_certificate_path: Path, ca_sha256: str) -> None:
    """Import `mininode-ca` into Guacamole's JVM `cacerts` keystore via an initContainer.

    Java applications ignore `SSL_CERT_FILE` and OS certificate bundles, reading
    exclusively from the JDK/JRE `cacerts` truststore. Because the container runs
    as a non-root user (`guacamole`), an `initContainer` copies the base `cacerts`
    file into an `emptyDir` volume, imports `ca.crt` with `keytool`, and mounts
    the resulting keystore at both Java 8 (`jre/lib/security/cacerts`) and
    Java 11+ (`lib/security/cacerts`) locations.
    """
    if not namespace_exists("guacamole"):
        print("[INFO] Skipping Guacamole CA setup; namespace not found.", flush=True)
        return
    print("[INFO] Configuring Guacamole Java CA trust...", flush=True)
    ensure_ca_configmap("guacamole", ca_certificate_path)
    command_result = run_kubectl(["get", "deployment", "-n", "guacamole", "-o", "json"], check=False)
    if command_result.returncode != 0:
        return

    updated_deployments = []
    for deployment in json.loads(command_result.stdout).get("items", []):
        deployment_name = deployment.get("metadata", {}).get("name", "")
        if "guacd" in deployment_name:
            continue
        containers = deployment["spec"]["template"]["spec"].get("containers", [])
        guacamole_container = next(
            (container for container in containers if "guacamole" in container.get("name", "") and "guacd" not in container.get("name", "")),
            None,
        )
        if not guacamole_container:
            continue

        original_deployment = copy.deepcopy(deployment)
        pod_template = deployment["spec"]["template"]
        pod_spec = pod_template["spec"]
        volumes = pod_spec.setdefault("volumes", [])
        for volume_definition in (
            {"name": "mininode-ca", "configMap": {"name": "mininode-ca"}},
            {"name": "java-cacerts", "emptyDir": {}},
        ):
            if not any(existing_volume.get("name") == volume_definition["name"] for existing_volume in volumes):
                volumes.append(volume_definition)

        init_container_fields = {
            "name": "import-mininode-ca",
            "image": guacamole_container["image"],
            "command": ["/bin/sh", "-c"],
            "args": [
                "SRC=$(find /opt/java/openjdk/jre/lib/security /opt/java /usr/lib/jvm -name cacerts 2>/dev/null | head -n 1); "
                "test -n \"$SRC\" && "
                "cp \"$SRC\" /cacerts-out/cacerts && "
                "keytool -delete -noprompt -alias mininode-ca -keystore /cacerts-out/cacerts -storepass changeit 2>/dev/null || true; "
                "keytool -importcert -noprompt -trustcacerts -alias mininode-ca "
                "-file /ca/ca.crt -keystore /cacerts-out/cacerts -storepass changeit"
            ],
            "volumeMounts": [
                {"name": "mininode-ca", "mountPath": "/ca/ca.crt", "subPath": "ca.crt"},
                {"name": "java-cacerts", "mountPath": "/cacerts-out"},
            ],
        }

        init_containers = pod_spec.setdefault("initContainers", [])
        existing_init_index = next(
            (index for index, init_container in enumerate(init_containers)
             if init_container.get("name") == "import-mininode-ca"),
            None,
        )
        if existing_init_index is None:
            init_containers.append(init_container_fields)
        else:
            existing_init = init_containers[existing_init_index]
            if any(existing_init.get(field) != value for field, value in init_container_fields.items()):
                init_containers[existing_init_index] = {**existing_init, **init_container_fields}

        mounts = guacamole_container.setdefault("volumeMounts", [])
        for cacerts_mount_path in (
            "/opt/java/openjdk/jre/lib/security/cacerts",
            "/opt/java/openjdk/lib/security/cacerts",
        ):
            if not any(mount.get("mountPath") == cacerts_mount_path for mount in mounts):
                mounts.append({
                    "name": "java-cacerts",
                    "mountPath": cacerts_mount_path,
                    "subPath": "cacerts",
                })

        set_pod_template_ca_annotation(pod_template, ca_sha256)

        if deployment != original_deployment:
            run_kubectl(["apply", "-f", "-"], input_text=json.dumps(prepare_manifest_for_apply(deployment)), check=False)
            updated_deployments.append(deployment_name)

    for deployment_name in updated_deployments:
        print(f"[INFO] Waiting for guacamole/{deployment_name} rollout...", flush=True)
        run_kubectl(["rollout", "status", f"deployment/{deployment_name}", "-n", "guacamole", "--timeout=180s"], check=False)


def patch_dss_job_templates() -> None:
    """Inject `mininode-ca` trust into Dataset Service's on-event Kubernetes Job templates.

    When a user is created, updated, or deleted in Dataset Service, the backend
    spawns an asynchronous `Job` from `/var/on-event-jobs/user-management-job-template.private.yaml`
    stored on the `dataset-service-data` PVC. Spawned `Job` pods do not inherit
    environment variables or mounts from `dataset-service-backend`, so the template
    itself must mount `mininode-ca` for `set_api_token.py` to reach Keycloak over HTTPS.
    """
    if not namespace_exists("dataset-service"):
        print("[INFO] Skipping Dataset Service job templates; namespace not found.", flush=True)
        return
    print("[INFO] Updating Dataset Service job templates...", flush=True)

    run_kubectl(
        ["wait", "--for=condition=ready", "pod", "-l", "app=dataset-service-backend", "-n", "dataset-service", "--timeout=120s"],
        check=False,
    )
    pod_result = run_kubectl([
        "get", "pod", "-n", "dataset-service",
        "-l", "app=dataset-service-backend",
        "--field-selector=status.phase=Running",
        "-o", "jsonpath={.items[0].metadata.name}",
    ], check=False)
    pod_name = pod_result.stdout.strip()
    if not pod_name:
        print("[WARN] No running dataset-service-backend pod found; skipping job template update.", flush=True)
        return

    with tempfile.TemporaryDirectory() as temporary_directory:
        for remote_directory in ("/var/on-event-jobs", "/var/on-event-jobs/k8s-templates"):
            list_files_result = run_kubectl(
                ["exec", "-n", "dataset-service", pod_name, "--", "ls", "-1", remote_directory],
                check=False,
            )
            if list_files_result.returncode != 0:
                continue

            for file_name in list_files_result.stdout.splitlines():
                if not file_name.endswith((".yaml", ".yml")):
                    continue
                remote_path = f"{remote_directory}/{file_name}"
                local_path = Path(temporary_directory) / file_name
                if run_kubectl(["cp", f"dataset-service/{pod_name}:{remote_path}", str(local_path)], check=False).returncode != 0:
                    continue

                content = local_path.read_text(encoding="utf-8")
                if not re.search(r"^\s*kind:\s*Job\s*$", content, re.M):
                    continue

                updated = content
                if "name: mininode-ca" not in updated:
                    updated = re.sub(
                        r"^([ \t]*)volumes:\s*$",
                        lambda match: (
                            f"{match.group(0)}\n"
                            f"{match.group(1)}  - name: mininode-ca\n"
                            f"{match.group(1)}    configMap:\n"
                            f"{match.group(1)}      name: mininode-ca"
                        ),
                        updated,
                        count=1,
                        flags=re.M,
                    )
                    updated = re.sub(
                        r"^([ \t]*)volumeMounts:\s*$",
                        lambda match: (
                            f"{match.group(0)}\n"
                            f"{match.group(1)}  - name: mininode-ca\n"
                            f"{match.group(1)}    mountPath: {CA_MOUNT_PATH}\n"
                            f"{match.group(1)}    subPath: ca.crt\n"
                            f"{match.group(1)}  - name: mininode-ca\n"
                            f"{match.group(1)}    mountPath: {CA_BUNDLE_MOUNT_PATH}\n"
                            f"{match.group(1)}    subPath: ca-bundle.crt"
                        ),
                        updated,
                        flags=re.M,
                    )
                elif CA_BUNDLE_MOUNT_PATH not in updated:
                    updated = re.sub(
                        rf"^([ \t]*)subPath:\s*ca\.crt\s*$",
                        lambda match: (
                            f"{match.group(0)}\n"
                            f"{match.group(1)[:-2]}- name: mininode-ca\n"
                            f"{match.group(1)}mountPath: {CA_BUNDLE_MOUNT_PATH}\n"
                            f"{match.group(1)}subPath: ca-bundle.crt"
                        ),
                        updated,
                        flags=re.M,
                    )

                if "SSL_CERT_FILE" not in updated:
                    updated = re.sub(
                        r"^([ \t]*)env:\s*$",
                        lambda match: (
                            f"{match.group(0)}\n"
                            f"{match.group(1)}  - name: SSL_CERT_FILE\n"
                            f"{match.group(1)}    value: {CA_BUNDLE_MOUNT_PATH}\n"
                            f"{match.group(1)}  - name: REQUESTS_CA_BUNDLE\n"
                            f"{match.group(1)}    value: {CA_BUNDLE_MOUNT_PATH}\n"
                            f"{match.group(1)}  - name: NODE_EXTRA_CA_CERTS\n"
                            f"{match.group(1)}    value: {CA_MOUNT_PATH}"
                        ),
                        updated,
                        flags=re.M,
                    )
                else:
                    updated = re.sub(
                        rf"(- name: (?:SSL_CERT_FILE|REQUESTS_CA_BUNDLE)\s*\n\s*value: ){re.escape(CA_MOUNT_PATH)}\b",
                        rf"\g<1>{CA_BUNDLE_MOUNT_PATH}",
                        updated,
                    )
                    if "NODE_EXTRA_CA_CERTS" not in updated:
                        updated = re.sub(
                            rf"^([ \t]*)(- name: SSL_CERT_FILE\s*\n[ \t]*value: \S+)",
                            lambda match: (
                                f"{match.group(0)}\n"
                                f"{match.group(1)}- name: NODE_EXTRA_CA_CERTS\n"
                                f"{match.group(1)}  value: {CA_MOUNT_PATH}"
                            ),
                            updated,
                            count=1,
                            flags=re.M,
                        )

                if updated != content:
                    local_path.write_text(updated, encoding="utf-8")
                    # Shell equivalent: kubectl cp ./<template>.yaml dataset-service/<pod>:/var/on-event-jobs/<template>.yaml
                    copy_result = run_kubectl(["cp", str(local_path), f"dataset-service/{pod_name}:{remote_path}"], check=False)
                    if copy_result.returncode != 0:
                        print(f"[WARN] Failed to copy updated job template to {remote_path}", flush=True)


def inject_ca_into_pod_spec(pod_spec: dict) -> None:
    """Mount `ca.crt` and `ca-bundle.crt` and configure CA env variables on a PodSpec in place."""
    volumes = pod_spec.setdefault("volumes", [])
    if not any(volume.get("name") == "mininode-ca" for volume in volumes):
        volumes.append({"name": "mininode-ca", "configMap": {"name": "mininode-ca"}})
    desired_mounts = (
        {"name": "mininode-ca", "mountPath": CA_MOUNT_PATH, "subPath": "ca.crt"},
        {"name": "mininode-ca", "mountPath": CA_BUNDLE_MOUNT_PATH, "subPath": "ca-bundle.crt"},
    )
    desired_environment_variables = {
        "SSL_CERT_FILE": CA_BUNDLE_MOUNT_PATH,
        "REQUESTS_CA_BUNDLE": CA_BUNDLE_MOUNT_PATH,
        "NODE_EXTRA_CA_CERTS": CA_MOUNT_PATH,
    }
    for container in pod_spec.get("containers", []):
        mounts = container.setdefault("volumeMounts", [])
        for desired_mount in desired_mounts:
            if not any(mount.get("mountPath") == desired_mount["mountPath"] for mount in mounts):
                mounts.append(dict(desired_mount))
        environment_variables = container.setdefault("env", [])
        for environment_variable_name, environment_variable_value in desired_environment_variables.items():
            existing_variable = next(
                (item for item in environment_variables if item.get("name") == environment_variable_name),
                None,
            )
            if existing_variable:
                existing_variable["value"] = environment_variable_value
            else:
                environment_variables.append({
                    "name": environment_variable_name,
                    "value": environment_variable_value,
                })
        container["env"] = environment_variables


def patch_kubeapps_apprepository_templates(ca_certificate_path: Path, ca_sha256: str) -> list[str]:
    """Patch Kubeapps `AppRepository` and sync `CronJob` specs with private CA trust; return updated CronJob names."""
    namespace = "kubeapps"
    if not namespace_exists(namespace):
        return []
    print("[INFO] Configuring Kubeapps AppRepository and asset-sync CA trust...", flush=True)
    ensure_ca_configmap(namespace, ca_certificate_path)

    # Patch AppRepository CRs first so apprepository-controller preserves CA trust on reconciliations.
    apprepository_result = run_kubectl(["get", "apprepository", "-n", namespace, "-o", "json"], check=False)
    if apprepository_result.returncode == 0:
        for apprepository in json.loads(apprepository_result.stdout).get("items", []):
            original_apprepository = copy.deepcopy(apprepository)
            sync_template = apprepository.setdefault("spec", {}).setdefault("syncJobPodTemplate", {})
            set_pod_template_ca_annotation(sync_template, ca_sha256)
            inject_ca_into_pod_spec(sync_template.setdefault("spec", {}))
            if apprepository != original_apprepository:
                run_kubectl(
                    ["apply", "-f", "-"],
                    input_text=json.dumps(prepare_manifest_for_apply(apprepository)),
                    check=False,
                )

    updated_cronjobs = []
    cronjobs_result = run_kubectl(["get", "cronjob", "-n", namespace, "-o", "json"], check=False)
    if cronjobs_result.returncode != 0:
        return updated_cronjobs
    for cronjob in json.loads(cronjobs_result.stdout).get("items", []):
        cronjob_name = cronjob.get("metadata", {}).get("name", "")
        if not cronjob_name.startswith("apprepo-kubeapps-sync-"):
            continue
        original_cronjob = copy.deepcopy(cronjob)
        pod_template = cronjob["spec"]["jobTemplate"]["spec"]["template"]
        set_pod_template_ca_annotation(pod_template, ca_sha256)
        inject_ca_into_pod_spec(pod_template["spec"])
        if cronjob != original_cronjob:
            run_kubectl(
                ["apply", "-f", "-"],
                input_text=json.dumps(prepare_manifest_for_apply(cronjob)),
                check=False,
            )
            updated_cronjobs.append(cronjob_name)
    return updated_cronjobs


def run_kubeapps_asset_sync(cronjob_names: list[str]) -> None:
    """Clean failed asset-sync Jobs and trigger an immediate sync for updated CronJobs."""
    namespace = "kubeapps"
    if not namespace_exists(namespace):
        return
    jobs_result = run_kubectl(["get", "job", "-n", namespace, "-o", "json"], check=False)
    if jobs_result.returncode == 0:
        for job in json.loads(jobs_result.stdout).get("items", []):
            job_name = job.get("metadata", {}).get("name", "")
            if not job_name.startswith("apprepo-kubeapps-sync-"):
                continue
            conditions = job.get("status", {}).get("conditions", [])
            if any(condition.get("type") == "Failed" and condition.get("status") == "True" for condition in conditions):
                run_kubectl(["delete", "job", job_name, "-n", namespace, "--ignore-not-found=true"], check=False)

    for cronjob_name in cronjob_names:
        sync_job_name = f"mininode-ca-sync-{int(time.time())}"
        if run_kubectl(
            ["create", "job", f"--from=cronjob/{cronjob_name}", sync_job_name, "-n", namespace],
            check=False,
        ).returncode == 0:
            run_kubectl(
                ["wait", "--for=condition=complete", f"job/{sync_job_name}", "-n", namespace, "--timeout=90s"],
                check=False,
            )


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Configure cluster OIDC CA trust, Ingress TLS secrets, and workload trust stores."
    )
    parser.add_argument(
        "--config",
        default=str(REPO_DIR / "config.private.yaml"),
        help="Path to the private configuration YAML file (default: config.private.yaml).",
    )
    parser.add_argument(
        "--mode",
        choices=["minikube", "k8s"],
        default=None,
        help="Target deployment mode; auto-detected if omitted.",
    )
    parsed_arguments = parser.parse_args()

    config_path = Path(parsed_arguments.config).resolve()
    configuration = load_config(config_path)
    domain = (configuration.get("public_domain") or "").strip()
    is_minikube = detect_minikube(parsed_arguments.mode, configuration)
    configure_kubectl_prefix(is_minikube)
    cluster_ip = get_cluster_ip(configuration, is_minikube)

    ca_certificate_path, _, tls_certificate_path, tls_private_key_path = ensure_pki(domain)
    ca_sha256 = hashlib.sha256(ca_certificate_path.read_bytes()).hexdigest()
    print(f"[INFO] Applying private TLS configuration for {domain}...", flush=True)

    if is_minikube:
        configure_minikube_apiserver_oidc_ca(ca_certificate_path, ca_sha256)
    else:
        print(
            f"[INFO] Production --k8s mode: copy {ca_certificate_path} to your control-plane nodes "
            "and pass --oidc-ca-file=/etc/kubernetes/pki/oidc-ca.crt to kube-apiserver."
        )

    configure_coredns_hosts(cluster_ip, domain)
    apply_tls_secrets_and_ingresses(tls_certificate_path, tls_private_key_path, domain)
    updated_sync_cronjobs = patch_kubeapps_apprepository_templates(ca_certificate_path, ca_sha256)

    namespaces_to_wait = []
    for namespace, deployments in ENV_CA_WORKLOADS.items():
        if not namespace_exists(namespace):
            continue
        print(f"[INFO] Configuring workload CA trust in {namespace}...", flush=True)
        ensure_ca_configmap(namespace, ca_certificate_path)
        for deployment_name in deployments:
            if patch_deployment_env_ca(namespace, deployment_name, ca_sha256):
                namespaces_to_wait.append((namespace, deployment_name))

    for namespace, deployment_name in namespaces_to_wait:
        print(f"[INFO] Waiting for {namespace}/{deployment_name} to roll out...", flush=True)
        run_kubectl(["rollout", "status", f"deployment/{deployment_name}", "-n", namespace, "--timeout=180s"], check=False)

    patch_guacamole_java_ca(ca_certificate_path, ca_sha256)
    patch_dss_job_templates()
    run_kubeapps_asset_sync(updated_sync_cronjobs)

    print(f"[OK] Configured cluster TLS and CA trust stores for '{domain}'")


if __name__ == "__main__":
    main()
