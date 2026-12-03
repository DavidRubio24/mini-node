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


def namespace_exists(ns: str) -> bool:
    """Return True if the given Kubernetes namespace exists."""
    return run(["kubectl", "get", "namespace", ns], check=False).returncode == 0


def configure_minikube_apiserver_oidc_ca(ca_crt: Path) -> None:
    """Configure `--oidc-ca-file` on Minikube's `kube-apiserver` static pod manifest."""
    run(["minikube", "cp", str(ca_crt), "/var/lib/minikube/certs/oidc-ca.crt"])
    py_patch = (
        "import pathlib; "
        "p = pathlib.Path('/etc/kubernetes/manifests/kube-apiserver.yaml'); "
        "t = p.read_text(); "
        "flag = '    - --oidc-ca-file=/var/lib/minikube/certs/oidc-ca.crt\\n'; "
        "t = t.replace('    - --oidc-issuer-url=', flag + '    - --oidc-issuer-url=', 1) "
        "if '--oidc-issuer-url=' in t and '--oidc-ca-file=' not in t else t; "
        "p.write_text(t)"
    )
    run(["minikube", "ssh", f"sudo python3 -c \"{py_patch}\""])

    # Wait for kube-apiserver static pod to restart and report ready.
    for _ in range(30):
        if run(["kubectl", "get", "--raw", "/readyz"], check=False).returncode == 0:
            return
        time.sleep(2)


def configure_coredns_hosts(cluster_ip: str, domain: str) -> None:
    """Add static host entries to CoreDNS so in-cluster pods resolve `domain`."""
    res = run(["kubectl", "get", "configmap", "coredns", "-n", "kube-system", "-o", "json"], check=False)
    if res.returncode != 0:
        return
    cm = json.loads(res.stdout)
    corefile = cm.get("data", {}).get("Corefile", "")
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
        cm["data"]["Corefile"] = corefile.replace("ready\n", "ready\n" + hosts_block, 1)
        run(["kubectl", "apply", "-f", "-"], input_text=json.dumps(cm))
        run(["kubectl", "rollout", "restart", "deployment/coredns", "-n", "kube-system"], check=False)


def apply_tls_secrets_and_ingresses(tls_crt: Path, tls_key: Path) -> None:
    """Replace `cert-manager` issuers with the local wildcard TLS Secret across all namespaces."""
    crt_b64 = base64.b64encode(tls_crt.read_bytes()).decode("ascii")
    key_b64 = base64.b64encode(tls_key.read_bytes()).decode("ascii")

    ns_res = run(["kubectl", "get", "namespaces", "-o", "json"])
    namespaces = [item["metadata"]["name"] for item in json.loads(ns_res.stdout).get("items", [])]

    for ns in namespaces:
        ing_res = run(["kubectl", "get", "ingress", "-n", ns, "-o", "json"], check=False)
        if ing_res.returncode != 0:
            continue
        ing_list = json.loads(ing_res.stdout).get("items", [])
        if not ing_list:
            continue

        # Collect all TLS secret names referenced by Ingress resources in this namespace.
        secret_names = {"mininode-tls"}
        for ing in ing_list:
            for tls_entry in ing.get("spec", {}).get("tls", []):
                if tls_entry.get("secretName"):
                    secret_names.add(tls_entry["secretName"])

            # Remove cert-manager annotation so cert-manager does not overwrite the secret.
            ann = ing.get("metadata", {}).get("annotations", {})
            if "cert-manager.io/cluster-issuer" in ann:
                ann.pop("cert-manager.io/cluster-issuer", None)
                ing["metadata"]["annotations"] = ann
                run(["kubectl", "apply", "-f", "-"], input_text=json.dumps(ing), check=False)

        for secret_name in secret_names:
            secret_obj = {
                "apiVersion": "v1",
                "kind": "Secret",
                "metadata": {"name": secret_name, "namespace": ns},
                "type": "kubernetes.io/tls",
                "data": {"tls.crt": crt_b64, "tls.key": key_b64},
            }
            run(["kubectl", "apply", "-f", "-"], input_text=json.dumps(secret_obj), check=False)


def ensure_ca_configmap(ns: str, ca_crt: Path) -> None:
    """Create or update the `mininode-ca` ConfigMap containing `ca.crt` in `ns`."""
    cm_obj = {
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {"name": "mininode-ca", "namespace": ns},
        "data": {"ca.crt": ca_crt.read_text(encoding="utf-8")},
    }
    run(["kubectl", "apply", "-f", "-"], input_text=json.dumps(cm_obj), check=False)


def patch_deployment_env_ca(ns: str, deploy_name: str) -> None:
    """Mount `mininode-ca` and set `SSL_CERT_FILE` / `REQUESTS_CA_BUNDLE` on a Deployment."""
    res = run(["kubectl", "get", "deployment", deploy_name, "-n", ns, "-o", "json"], check=False)
    if res.returncode != 0:
        return
    dep = json.loads(res.stdout)
    pod_spec = dep["spec"]["template"]["spec"]

    volumes = pod_spec.setdefault("volumes", [])
    if not any(v.get("name") == "mininode-ca" for v in volumes):
        volumes.append({"name": "mininode-ca", "configMap": {"name": "mininode-ca"}})

    for container in pod_spec.get("containers", []):
        mounts = container.setdefault("volumeMounts", [])
        if not any(m.get("mountPath") == CA_MOUNT_PATH for m in mounts):
            mounts.append({
                "name": "mininode-ca",
                "mountPath": CA_MOUNT_PATH,
                "subPath": "ca.crt",
            })

        envs = container.setdefault("env", [])
        for key in ("SSL_CERT_FILE", "REQUESTS_CA_BUNDLE"):
            existing = next((e for e in envs if e.get("name") == key), None)
            if existing:
                existing["value"] = CA_MOUNT_PATH
            else:
                envs.append({"name": key, "value": CA_MOUNT_PATH})

    run(["kubectl", "apply", "-f", "-"], input_text=json.dumps(dep), check=False)


def patch_guacamole_java_ca(ca_crt: Path) -> None:
    """Import `mininode-ca` into Guacamole's JVM `cacerts` keystore via an initContainer.

    Java applications ignore `SSL_CERT_FILE` and OS certificate bundles, reading
    exclusively from the JDK `cacerts` truststore. Because the container runs as a
    non-root user (`guacamole`), an `initContainer` copies the base `cacerts` file
    into an `emptyDir` volume, imports `ca.crt` with `keytool`, and mounts the
    resulting keystore into the main container.
    """
    if not namespace_exists("guacamole"):
        return
    ensure_ca_configmap("guacamole", ca_crt)
    res = run(["kubectl", "get", "deployment", "-n", "guacamole", "-o", "json"], check=False)
    if res.returncode != 0:
        return

    for dep in json.loads(res.stdout).get("items", []):
        containers = dep["spec"]["template"]["spec"].get("containers", [])
        guac_container = next(
            (c for c in containers if "guacamole" in c.get("name", "") and "guacd" not in c.get("name", "")),
            None,
        )
        if not guac_container:
            continue

        pod_spec = dep["spec"]["template"]["spec"]
        volumes = pod_spec.setdefault("volumes", [])
        for vol in (
            {"name": "mininode-ca", "configMap": {"name": "mininode-ca"}},
            {"name": "java-cacerts", "emptyDir": {}},
        ):
            if not any(v.get("name") == vol["name"] for v in volumes):
                volumes.append(vol)

        init_containers = pod_spec.setdefault("initContainers", [])
        if not any(ic.get("name") == "import-mininode-ca" for ic in init_containers):
            init_containers.append({
                "name": "import-mininode-ca",
                "image": guac_container["image"],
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

        mounts = guac_container.setdefault("volumeMounts", [])
        if not any(m.get("name") == "java-cacerts" for m in mounts):
            mounts.append({
                "name": "java-cacerts",
                "mountPath": "/opt/java/openjdk/lib/security/cacerts",
                "subPath": "cacerts",
            })

        run(["kubectl", "apply", "-f", "-"], input_text=json.dumps(dep), check=False)


def patch_dss_job_templates() -> None:
    """Inject `mininode-ca` trust into Dataset Service's on-event Kubernetes Job templates.

    When a user is created, updated, or deleted in Dataset Service, the backend
    spawns an asynchronous `Job` from `/var/on-event-jobs/user-management-job-template.private.yaml`
    stored on the `dataset-service-data` PVC. Spawned `Job` pods do not inherit
    environment variables or mounts from `dataset-service-backend`, so the template
    itself must mount `mininode-ca` for `set_api_token.py` to reach Keycloak over HTTPS.
    """
    if not namespace_exists("dataset-service"):
        return
    pod_res = run([
        "kubectl", "get", "pod", "-n", "dataset-service",
        "-l", "app=dataset-service-backend",
        "-o", "jsonpath={.items[0].metadata.name}",
    ], check=False)
    pod_name = pod_res.stdout.strip()
    if not pod_name:
        return

    with tempfile.TemporaryDirectory() as tmpdir:
        for remote_dir in ("/var/on-event-jobs", "/var/on-event-jobs/k8s-templates"):
            ls_res = run(
                ["kubectl", "exec", "-n", "dataset-service", pod_name, "--", "ls", "-1", remote_dir],
                check=False,
            )
            if ls_res.returncode != 0:
                continue

            for fname in ls_res.stdout.splitlines():
                if not fname.endswith((".yaml", ".yml")):
                    continue
                remote_path = f"{remote_dir}/{fname}"
                local_path = Path(tmpdir) / fname
                if run(["kubectl", "cp", f"dataset-service/{pod_name}:{remote_path}", str(local_path)], check=False).returncode != 0:
                    continue

                content = local_path.read_text(encoding="utf-8")
                if not re.search(r"^\s*kind:\s*Job\s*$", content, re.M):
                    continue

                updated = content
                if "name: mininode-ca" not in updated:
                    updated = re.sub(
                        r"^([ \t]*)volumes:\s*$",
                        lambda m: (
                            f"{m.group(0)}\n"
                            f"{m.group(1)}  - name: mininode-ca\n"
                            f"{m.group(1)}    configMap:\n"
                            f"{m.group(1)}      name: mininode-ca"
                        ),
                        updated,
                        count=1,
                        flags=re.M,
                    )
                    updated = re.sub(
                        r"^([ \t]*)volumeMounts:\s*$",
                        lambda m: (
                            f"{m.group(0)}\n"
                            f"{m.group(1)}  - name: mininode-ca\n"
                            f"{m.group(1)}    mountPath: {CA_MOUNT_PATH}\n"
                            f"{m.group(1)}    subPath: ca.crt"
                        ),
                        updated,
                        flags=re.M,
                    )

                if "SSL_CERT_FILE" not in updated:
                    updated = re.sub(
                        r"^([ \t]*)env:\s*$",
                        lambda m: (
                            f"{m.group(0)}\n"
                            f"{m.group(1)}  - name: SSL_CERT_FILE\n"
                            f"{m.group(1)}    value: {CA_MOUNT_PATH}\n"
                            f"{m.group(1)}  - name: REQUESTS_CA_BUNDLE\n"
                            f"{m.group(1)}    value: {CA_MOUNT_PATH}"
                        ),
                        updated,
                        flags=re.M,
                    )

                if updated != content:
                    local_path.write_text(updated, encoding="utf-8")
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
    args = parser.parse_args()

    config_path = Path(args.config).resolve()
    cfg = load_config(config_path)
    domain = (cfg.get("public_domain") or "").strip()
    is_minikube = detect_minikube(args.mode, cfg)
    cluster_ip = get_cluster_ip(cfg, is_minikube)

    ca_crt, _, tls_crt, tls_key = ensure_pki(domain)

    if is_minikube:
        configure_minikube_apiserver_oidc_ca(ca_crt)
    else:
        print(
            f"[INFO] Production --k8s mode: copy {ca_crt} to your control-plane nodes "
            "and pass --oidc-ca-file=/etc/kubernetes/pki/oidc-ca.crt to kube-apiserver."
        )

    configure_coredns_hosts(cluster_ip, domain)
    apply_tls_secrets_and_ingresses(tls_crt, tls_key)

    for ns, deployments in ENV_CA_WORKLOADS.items():
        if not namespace_exists(ns):
            continue
        ensure_ca_configmap(ns, ca_crt)
        for dep in deployments:
            patch_deployment_env_ca(ns, dep)

    patch_guacamole_java_ca(ca_crt)
    patch_dss_job_templates()

    for ns, deployments in ENV_CA_WORKLOADS.items():
        if not namespace_exists(ns):
            continue
        for dep in deployments:
            run(["kubectl", "rollout", "status", f"deployment/{dep}", "-n", ns], check=False)

    print(f"[OK] Configured cluster TLS and CA trust stores for '{domain}'")


if __name__ == "__main__":
    main()
