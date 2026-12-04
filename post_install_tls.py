#!/usr/bin/env python3
"""Post-installation TLS and CA trust configuration for private/internal mini-node domains.

Run this script AFTER `install.py` completes to configure every internal cluster
component that communicates over HTTPS with `<public_domain>` (hairpin OIDC/API calls):

1. `kube-apiserver` OIDC CA trust: Copies `ca.crt` into the Minikube control plane
   and passes `--oidc-ca-file=/var/lib/minikube/certs/oidc-ca.crt` so Kubernetes
   validates OIDC tokens issued by Keycloak (required by Kubeapps).
2. CoreDNS internal resolution: Adds a `hosts` block to the `coredns` ConfigMap
   so pods resolve `<public_domain>`, `auth.<public_domain>`, and `harbor.<public_domain>`
   directly to the cluster Ingress IP.
3. Ingress TLS certificates: Strips `cert-manager.io/cluster-issuer` annotations
   (preventing failed ACME HTTP-01 challenges) and populates all referenced TLS
   Secrets across every namespace with the local wildcard certificate.
4. Python/Go workload CA trust: Mounts the `mininode-ca` ConfigMap and sets
   `SSL_CERT_FILE` and `REQUESTS_CA_BUNDLE` on `kubeapps`, `dataset-service`,
   `orthanc`, and `dsws-operator` (`dsws-operator-chaimeleon-operator` webhook).
5. Java `cacerts` trust (Guacamole): Injects an `initContainer` using `keytool`
   to import `mininode-ca` into a writable copy of the JVM `cacerts` keystore.
6. Asynchronous user-provisioning job templates: Patches `/var/on-event-jobs/*.yaml`
   on the `dataset-service` PVC so spawned user creation/deletion `Job` pods
   mount `mininode-ca` when calling Keycloak to set external-sharing API tokens.

Usage:
    python3 post_install_tls.py
    python3 post_install_tls.py --config config.private.yaml --mode minikube
"""

import argparse
import base64
import json
import re
import tempfile
import time
from pathlib import Path
from pre_install_tls import REPO_DIR, detect_minikube, ensure_pki, get_cluster_ip, load_config, run

# Deployments using OpenSSL, Go crypto/x509, Python ssl/requests, or urllib3
# that honor SSL_CERT_FILE and REQUESTS_CA_BUNDLE environment variables.
ENV_CA_WORKLOADS = {
    "kubeapps": [
        "kubeapps",
        "kubeapps-internal-kubeops",
        "kubeapps-internal-apprepository-controller",
    ],
    "dataset-service": [
        "dataset-service-backend",
    ],
    "orthanc": [
        "orthanc",
        "orthanc-wrapper",
    ],
    "dsws-operator": [
        "dsws-operator-chaimeleon-operator",
    ],
}

CA_MOUNT_PATH = "/etc/ssl/certs/mininode-ca.crt"


def namespace_exists(namespace: str) -> bool:
    """Return True if the given Kubernetes namespace exists."""
    return run(["kubectl", "get", "namespace", namespace], check=False).returncode == 0


def configure_minikube_apiserver_oidc_ca(ca_certificate_path: Path) -> None:
    """Configure `--oidc-ca-file` on Minikube's `kube-apiserver` static pod manifest."""
    print("[INFO] Configuring Kubernetes API server OIDC CA trust...", flush=True)
    # minikube cp certs.private/ca.crt /var/lib/minikube/certs/oidc-ca.crt
    run(["minikube", "cp", str(ca_certificate_path), "/var/lib/minikube/certs/oidc-ca.crt"])
    python_patch_script = (
        "import pathlib; "
        "p = pathlib.Path('/etc/kubernetes/manifests/kube-apiserver.yaml'); "
        "t = p.read_text(); "
        "flag = '    - --oidc-ca-file=/var/lib/minikube/certs/oidc-ca.crt\\n'; "
        "t = t.replace('    - --oidc-issuer-url=', flag + '    - --oidc-issuer-url=', 1) "
        "if '--oidc-issuer-url=' in t and '--oidc-ca-file=' not in t else t; "
        "p.write_text(t)"
    )
    run(["minikube", "ssh", f"sudo python3 -c \"{python_patch_script}\""])

    # Wait for kube-apiserver static pod to restart and report ready.
    for _ in range(30):
        if run(["kubectl", "get", "--raw", "/readyz"], check=False).returncode == 0:
            return
        time.sleep(2)


def configure_coredns_hosts(cluster_ip: str, domain: str) -> None:
    """Add static host entries to CoreDNS so in-cluster pods resolve `domain`."""
    print("[INFO] Configuring in-cluster DNS...", flush=True)
    command_result = run(["kubectl", "get", "configmap", "coredns", "-n", "kube-system", "-o", "json"], check=False)
    if command_result.returncode != 0:
        return
    config_map = json.loads(command_result.stdout)
    corefile = config_map.get("data", {}).get("Corefile", "")
    if domain in corefile:
        return

    hosts_block = (
        "    hosts {\n"
        f"        {cluster_ip} {domain}\n"
        f"        {cluster_ip} auth.{domain}\n"
        f"        {cluster_ip} harbor.{domain}\n"
        "        fallthrough\n"
        "    }\n"
    )
    if "ready\n" in corefile:
        config_map["data"]["Corefile"] = corefile.replace("ready\n", "ready\n" + hosts_block, 1)
        # kubectl apply -f - < coredns-configmap.json
        run(["kubectl", "apply", "-f", "-"], input_text=json.dumps(config_map))
        run(["kubectl", "rollout", "restart", "deployment/coredns", "-n", "kube-system"], check=False)


def apply_tls_secrets_and_ingresses(tls_certificate_path: Path, tls_private_key_path: Path) -> None:
    """Replace `cert-manager` issuers with the local wildcard TLS Secret across all namespaces."""
    print("[INFO] Updating ingress TLS secrets...", flush=True)
    certificate_base64 = base64.b64encode(tls_certificate_path.read_bytes()).decode("ascii")
    private_key_base64 = base64.b64encode(tls_private_key_path.read_bytes()).decode("ascii")

    namespaces_result = run(["kubectl", "get", "namespaces", "-o", "json"])
    namespaces = [item["metadata"]["name"] for item in json.loads(namespaces_result.stdout).get("items", [])]

    for namespace in namespaces:
        ingress_result = run(["kubectl", "get", "ingress", "-n", namespace, "-o", "json"], check=False)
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
                run(["kubectl", "apply", "-f", "-"], input_text=json.dumps(ingress), check=False)

        for secret_name in secret_names:
            secret_object = {
                "apiVersion": "v1",
                "kind": "Secret",
                "metadata": {"name": secret_name, "namespace": namespace},
                "type": "kubernetes.io/tls",
                "data": {"tls.crt": certificate_base64, "tls.key": private_key_base64},
            }
            # Shell equivalent: kubectl apply -f - < tls-secret.json
            run(["kubectl", "apply", "-f", "-"], input_text=json.dumps(secret_object), check=False)


def ensure_ca_configmap(namespace: str, ca_certificate_path: Path) -> None:
    """Create or update the `mininode-ca` ConfigMap containing the CA certificate in `namespace`."""
    print(f"[INFO] Installing CA trust in namespace {namespace}...", flush=True)
    config_map_object = {
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {"name": "mininode-ca", "namespace": namespace},
        "data": {"ca.crt": ca_certificate_path.read_text(encoding="utf-8")},
    }
    run(["kubectl", "apply", "-f", "-"], input_text=json.dumps(config_map_object), check=False)


def patch_deployment_env_ca(namespace: str, deployment_name: str) -> None:
    """Mount `mininode-ca` and set `SSL_CERT_FILE` / `REQUESTS_CA_BUNDLE` on a Deployment."""
    command_result = run(["kubectl", "get", "deployment", deployment_name, "-n", namespace, "-o", "json"], check=False)
    if command_result.returncode != 0:
        return
    deployment = json.loads(command_result.stdout)
    pod_spec = deployment["spec"]["template"]["spec"]

    volumes = pod_spec.setdefault("volumes", [])
    if not any(volume.get("name") == "mininode-ca" for volume in volumes):
        volumes.append({"name": "mininode-ca", "configMap": {"name": "mininode-ca"}})

    for container in pod_spec.get("containers", []):
        mounts = container.setdefault("volumeMounts", [])
        if not any(mount.get("mountPath") == CA_MOUNT_PATH for mount in mounts):
            mounts.append({
                "name": "mininode-ca",
                "mountPath": CA_MOUNT_PATH,
                "subPath": "ca.crt",
            })

        environment_variables = container.setdefault("env", [])
        for environment_variable_name in ("SSL_CERT_FILE", "REQUESTS_CA_BUNDLE"):
            existing_environment_variable = next(
                (environment_variable for environment_variable in environment_variables
                 if environment_variable.get("name") == environment_variable_name),
                None,
            )
            if existing_environment_variable:
                existing_environment_variable["value"] = CA_MOUNT_PATH
            else:
                environment_variables.append({"name": environment_variable_name, "value": CA_MOUNT_PATH})

    run(["kubectl", "apply", "-f", "-"], input_text=json.dumps(deployment), check=False)


def patch_guacamole_java_ca(ca_certificate_path: Path) -> None:
    """Import `mininode-ca` into Guacamole's JVM `cacerts` keystore via an initContainer.

    Java applications ignore `SSL_CERT_FILE` and OS certificate bundles, reading
    exclusively from the JDK `cacerts` truststore. Because the container runs as a
    non-root user (`guacamole`), an `initContainer` copies the base `cacerts` file
    into an `emptyDir` volume, imports `ca.crt` with `keytool`, and mounts the
    resulting keystore into the main container.
    """
    if not namespace_exists("guacamole"):
        print("[INFO] Skipping Guacamole CA setup; namespace not found.", flush=True)
        return
    print("[INFO] Configuring Guacamole Java CA trust...", flush=True)
    ensure_ca_configmap("guacamole", ca_certificate_path)
    command_result = run(["kubectl", "get", "deployment", "-n", "guacamole", "-o", "json"], check=False)
    if command_result.returncode != 0:
        return

    for deployment in json.loads(command_result.stdout).get("items", []):
        containers = deployment["spec"]["template"]["spec"].get("containers", [])
        guacamole_container = next(
            (container for container in containers if "guacamole" in container.get("name", "") and "guacd" not in container.get("name", "")),
            None,
        )
        if not guacamole_container:
            continue

        pod_spec = deployment["spec"]["template"]["spec"]
        volumes = pod_spec.setdefault("volumes", [])
        for volume_definition in (
            {"name": "mininode-ca", "configMap": {"name": "mininode-ca"}},
            {"name": "java-cacerts", "emptyDir": {}},
        ):
            if not any(existing_volume.get("name") == volume_definition["name"] for existing_volume in volumes):
                volumes.append(volume_definition)

        init_containers = pod_spec.setdefault("initContainers", [])
        if not any(init_container.get("name") == "import-mininode-ca" for init_container in init_containers):
            # The pod runs this shell script in its init container before Guacamole starts.
            # The shell script is stored in the container's `args` field below.
            init_containers.append({
                "name": "import-mininode-ca",
                "image": guacamole_container["image"],
                "command": ["/bin/sh", "-c"],
                "args": [
                    "SRC=$(find /usr/lib/jvm /opt/java -name cacerts 2>/dev/null | head -n 1); "
                    "cp \"$SRC\" /cacerts-out/cacerts && "
                    "keytool -importcert -noprompt -trustcacerts -alias mininode-ca "
                    "-file /ca/ca.crt -keystore /cacerts-out/cacerts -storepass changeit"
                ],
                "volumeMounts": [
                    {"name": "mininode-ca", "mountPath": "/ca/ca.crt", "subPath": "ca.crt"},
                    {"name": "java-cacerts", "mountPath": "/cacerts-out"},
                ],
            })

        mounts = guacamole_container.setdefault("volumeMounts", [])
        if not any(mount.get("name") == "java-cacerts" for mount in mounts):
            mounts.append({
                "name": "java-cacerts",
                "mountPath": "/opt/java/openjdk/lib/security/cacerts",
                "subPath": "cacerts",
            })

        run(["kubectl", "apply", "-f", "-"], input_text=json.dumps(deployment), check=False)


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
    pod_result = run([
        "kubectl", "get", "pod", "-n", "dataset-service",
        "-l", "app=dataset-service-backend",
        "-o", "jsonpath={.items[0].metadata.name}",
    ], check=False)
    pod_name = pod_result.stdout.strip()
    if not pod_name:
        return

    with tempfile.TemporaryDirectory() as temporary_directory:
        for remote_dir in ("/var/on-event-jobs", "/var/on-event-jobs/k8s-templates"):
            list_files_result = run(
                ["kubectl", "exec", "-n", "dataset-service", pod_name, "--", "ls", "-1", remote_dir],
                check=False,
            )
            if list_files_result.returncode != 0:
                continue

            for file_name in list_files_result.stdout.splitlines():
                if not file_name.endswith((".yaml", ".yml")):
                    continue
                remote_path = f"{remote_dir}/{file_name}"
                local_path = Path(temporary_directory) / file_name
                if run(["kubectl", "cp", f"dataset-service/{pod_name}:{remote_path}", str(local_path)], check=False).returncode != 0:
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
                            f"{match.group(1)}    subPath: ca.crt"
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
                            f"{match.group(1)}    value: {CA_MOUNT_PATH}\n"
                            f"{match.group(1)}  - name: REQUESTS_CA_BUNDLE\n"
                            f"{match.group(1)}    value: {CA_MOUNT_PATH}"
                        ),
                        updated,
                        flags=re.M,
                    )

                if updated != content:
                    local_path.write_text(updated, encoding="utf-8")
                    # Shell equivalent: kubectl cp ./<template>.yaml dataset-service/<pod>:/var/on-event-jobs/<template>.yaml
                    run(["kubectl", "cp", str(local_path), f"dataset-service/{pod_name}:{remote_path}"], check=False)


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
    cluster_ip = get_cluster_ip(configuration, is_minikube)

    ca_certificate_path, _, tls_certificate_path, tls_private_key_path = ensure_pki(domain)
    print(f"[INFO] Applying private TLS configuration for {domain}...", flush=True)

    if is_minikube:
        configure_minikube_apiserver_oidc_ca(ca_certificate_path)
    else:
        print(
            f"[INFO] Production --k8s mode: copy {ca_certificate_path} to your control-plane nodes "
            "and pass --oidc-ca-file=/etc/kubernetes/pki/oidc-ca.crt to kube-apiserver."
        )

    configure_coredns_hosts(cluster_ip, domain)
    apply_tls_secrets_and_ingresses(tls_certificate_path, tls_private_key_path)

    for namespace, deployments in ENV_CA_WORKLOADS.items():
        if not namespace_exists(namespace):
            continue
        print(f"[INFO] Configuring workload CA trust in {namespace}...", flush=True)
        ensure_ca_configmap(namespace, ca_certificate_path)
        for deployment_name in deployments:
            patch_deployment_env_ca(namespace, deployment_name)

    patch_guacamole_java_ca(ca_certificate_path)
    patch_dss_job_templates()

    for namespace, deployments in ENV_CA_WORKLOADS.items():
        if not namespace_exists(namespace):
            continue
        print(f"[INFO] Waiting for deployments in {namespace} to roll out...", flush=True)
        for deployment_name in deployments:
            run(["kubectl", "rollout", "status", f"deployment/{deployment_name}", "-n", namespace], check=False)

    print(f"[OK] Configured cluster TLS and CA trust stores for '{domain}'")


if __name__ == "__main__":
    main()
