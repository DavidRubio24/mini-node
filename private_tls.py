"""Private/internal domain PKI, DNS, and cluster CA trust helpers for mini-node.

When `public_domain` is not publicly resolvable (e.g. `mininode.internal`),
Let's Encrypt / cert-manager HTTP-01 validation cannot succeed. When
`--private-tls` or `--private-tls-only` is passed to `install.py`, this module
automates end-to-end TLS trust without modifying `install(flavor)`:

- Before `install(flavor)` (`prepare_private_tls`):
  1. Generates a persistent 10-year Root CA (`certs.private/ca.crt`,
     `certs.private/ca.key`) with `basicConstraints=CA:TRUE` and
     `keyUsage=keyCertSign,cRLSign` (required by Python 3.13+ strict X.509
     verification in services such as `orthanc-auth-service`), plus a wildcard
     leaf certificate (`certs.private/tls.crt`, `certs.private/tls.key`) with
     SANs covering `<public_domain>` and `*.<public_domain>`.
  2. Installs the Root CA into `/usr/local/share/ca-certificates/mininode-ca.crt`
     on the host (`update-ca-certificates`) so host tools (`curl`, `python3`,
     `kubectl`, `helm`) trust the domain during setup.
  3. Idempotently maps `<public_domain>`, `auth.<public_domain>`, and
     `harbor.<public_domain>` in `/etc/hosts` on the host and inside the
     Minikube VM (rewriting `/etc/hosts` in place inside Minikube to avoid
     `sed -i` device-busy errors on bind-mounted `/etc/hosts`).

- After `install(flavor)` (`configure_cluster_private_tls`):
  1. Minikube `kube-apiserver` OIDC CA trust: copies `ca.crt` to
     `/var/lib/minikube/certs/oidc-ca.crt` and sets `--oidc-ca-file` (or updates
     `AuthenticationConfiguration` `certificateAuthority` when
     `--authentication-config` is used) so Kubernetes validates Keycloak OIDC
     tokens (required by Kubeapps).
  2. CoreDNS internal resolution: consolidates CoreDNS `hosts` entries into a
     single `hosts` block (preserving existing entries such as
     `host.minikube.internal`) so pods resolve `<public_domain>` and its
     subdomains to the cluster Ingress IP.
  3. Ingress TLS & cert-manager cleanup: strips `cert-manager.io/cluster-issuer`
     annotations from Ingress resources, removes stale `Certificate`,
     `CertificateRequest`, `Order`, and `Challenge` objects, and populates all
     Ingress TLS Secrets across namespaces with the local wildcard certificate.
  4. Workload CA trust (`ENV_CA_WORKLOADS`): creates `ConfigMap/mininode-ca`
     storing both `ca-bundle.crt` (host public CA bundle + `ca.crt`, mounted for
     `SSL_CERT_FILE` and `REQUESTS_CA_BUNDLE`) and `ca.crt` (mounted for
     `NODE_EXTRA_CA_CERTS`) on `kubeapps` (`kubeapps`,
     `kubeapps-internal-kubeops`, `kubeapps-internal-kubeappsapis`,
     `kubeapps-internal-apprepository-controller`), `dataset-service`, `orthanc`
     (`orthanc`, `orthanc-wrapper`, `orthanc-auth-service`), `dsws-operator`,
     `jobman-service`, and `fem-client`, using the `mini-node.io/ca-sha256`
     annotation to trigger rolling restarts whenever the CA changes.
  5. Kubeapps asset sync: patches `AppRepository` (`spec.syncJobPodTemplate`)
     and its sync `CronJob` before controller rollout, then prunes failed sync
     jobs and triggers a clean sync.
  6. Guacamole Java `cacerts`: injects an `initContainer` (`keytool`) into
     `guacamole-guacamole` (skipping `guacd`) and mounts the updated keystore at
     both Java 8 (`jre/lib/security/cacerts`) and Java 11+ (`lib/security/cacerts`).
  7. Dataset Service job templates: waits for `dataset-service-backend` to roll
     out and patches `/var/on-event-jobs/*.yaml` and
     `/var/on-event-jobs/k8s-templates/*.yaml` on the PVC so asynchronous
     user-provisioning `Job` pods trust Keycloak over HTTPS.
"""

import base64
import copy
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
import yaml

REPO_DIR = Path(__file__).resolve().parent
CERTS_DIR = REPO_DIR / "certs.private"
CA_SYSTEM_PATH = Path("/usr/local/share/ca-certificates/mininode-ca.crt")
HOSTS_MARKER = "# mini-node-private-domain"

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
MANAGED_BY_ANNOTATION = "mini-node.io/managed-by"
MANAGED_BY_VALUE = "private-tls"
PEM_CERT_PATTERN = re.compile(
    r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
    re.DOTALL,
)
SYSTEM_CA_BUNDLE_CANDIDATES = (
    Path("/etc/ssl/certs/ca-certificates.crt"),
    Path("/etc/pki/tls/certs/ca-bundle.crt"),
)

KUBECTL_PREFIX = ["kubectl"]


def run(command_arguments: list[str], input_text: str | None = None, check: bool = True) -> subprocess.CompletedProcess:
    """Execute a subprocess command with captured stdout/stderr."""
    return subprocess.run(
        command_arguments,
        input=input_text,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=check,
    )


def is_minikube_environment() -> bool:
    """Return True if active kubectl context or local Minikube daemon points to a Minikube cluster."""
    kubectl_context_result = run(["kubectl", "config", "current-context"], check=False)
    if kubectl_context_result.returncode == 0 and kubectl_context_result.stdout.strip() == "minikube":
        return True
    return run(["minikube", "status"], check=False).returncode == 0


def warn_if_k8s_mode_on_minikube(kubeapiserver_ip: str = "") -> None:
    """Warn if `--k8s` is active while a Minikube cluster or Minikube IP appears to be configured."""
    if is_minikube_environment():
        print(
            "[WARN] --k8s was specified, but a Minikube cluster was detected. "
            "Minikube-specific steps (Minikube /etc/hosts and kube-apiserver OIDC CA configuration) "
            "will be skipped; omit `--k8s` if targeting Minikube.",
            file=sys.stderr,
            flush=True,
        )
        return
    normalized_ip = (kubeapiserver_ip or "").strip()
    if normalized_ip.startswith("192.168.49."):
        print(
            f"[WARN] --k8s was specified, but kubeapiserver_ip ('{normalized_ip}') is still set to a Minikube IP (192.168.49.x). "
            "Update kubeapiserver_ip in config.private.yaml to your cluster IP, or omit `--k8s` if targeting Minikube.",
            file=sys.stderr,
            flush=True,
        )


def get_cluster_ip(kubeapiserver_ip: str, is_minikube: bool) -> str:
    """Resolve the IP address where the Ingress controller accepts HTTPS traffic."""
    if is_minikube:
        command_result = run(["minikube", "ip"], check=False)
        if command_result.returncode == 0 and command_result.stdout.strip():
            return command_result.stdout.strip()
    configured_ip = (kubeapiserver_ip or "").strip()
    if configured_ip:
        return configured_ip.split(":")[0]
    return "127.0.0.1"


def ca_certificate_has_required_extensions(ca_certificate_path: Path) -> bool:
    """Return True if an existing Root CA includes CA:TRUE and keyCertSign extensions."""
    command_result = run(["openssl", "x509", "-in", str(ca_certificate_path), "-noout", "-text"], check=False)
    if command_result.returncode != 0:
        return False
    certificate_text = command_result.stdout
    return "CA:TRUE" in certificate_text and "Certificate Sign" in certificate_text


def leaf_certificate_matches_domain(tls_certificate_path: Path, domain: str) -> bool:
    """Return True if an existing leaf certificate covers `domain` and `*.domain`."""
    command_result = run(
        ["openssl", "x509", "-in", str(tls_certificate_path), "-noout", "-ext", "subjectAltName"],
        check=False,
    )
    if command_result.returncode != 0:
        return False
    subject_alt_name_text = command_result.stdout
    return f"DNS:{domain}" in subject_alt_name_text and f"DNS:*.{domain}" in subject_alt_name_text


def resolve_config_path(raw_path: str) -> Path:
    """Expand `~` and resolve relative certificate paths against the repository root."""
    expanded = Path(raw_path).expanduser()
    if expanded.is_absolute():
        return expanded
    return (REPO_DIR / expanded).resolve()


def extract_pem_certificates(pem_text: str) -> list[str]:
    """Extract all stripped PEM certificate blocks from `pem_text`, preserving order."""
    return [block.strip() for block in PEM_CERT_PATTERN.findall(pem_text or "")]


def validate_existing_ca_file(ca_path: Path) -> Path:
    """Validate that an existing CA file exists and contains valid PEM X.509 certificate(s)."""
    if not ca_path.is_file():
        print(f"Error: Configured CA certificate file not found: {ca_path}", file=sys.stderr)
        sys.exit(1)
    pem_blocks = extract_pem_certificates(ca_path.read_text(encoding="utf-8", errors="ignore"))
    if not pem_blocks:
        print(f"Error: No PEM certificates found in {ca_path}", file=sys.stderr)
        sys.exit(1)

    has_ca_extensions = False
    for index, pem_block in enumerate(pem_blocks):
        command_result = run(
            ["openssl", "x509", "-noout", "-text"],
            input_text=f"{pem_block}\n",
            check=False,
        )
        if command_result.returncode != 0:
            print(
                f"Error: Invalid X.509 certificate at index {index} in {ca_path}: "
                f"{command_result.stderr.strip()}",
                file=sys.stderr,
            )
            sys.exit(1)
        certificate_text = command_result.stdout
        if "CA:TRUE" in certificate_text and "Certificate Sign" in certificate_text:
            has_ca_extensions = True

    if not has_ca_extensions:
        print(
            f"[WARN] No certificate in {ca_path} has both CA:TRUE and keyCertSign; "
            "strict TLS clients (e.g. Python 3.13+) may reject it.",
            file=sys.stderr,
            flush=True,
        )
    return ca_path


def _sign_leaf_certificate(
    domain: str,
    ca_certificate_path: Path,
    ca_private_key_path: Path,
    tls_certificate_path: Path,
    tls_private_key_path: Path,
) -> None:
    """Generate and sign a wildcard leaf certificate for `domain` and `*.domain`."""
    CERTS_DIR.mkdir(parents=True, exist_ok=True)
    csr_path = CERTS_DIR / "tls.csr"
    extensions_path = CERTS_DIR / "tls.ext"
    serial_path = CERTS_DIR / "ca.srl"
    extensions_path.write_text(
        "authorityKeyIdentifier=keyid,issuer\n"
        "basicConstraints=CA:FALSE\n"
        "keyUsage = digitalSignature, nonRepudiation, keyEncipherment, dataEncipherment\n"
        "subjectAltName = @alt_names\n"
        "[alt_names]\n"
        f"DNS.1 = {domain}\n"
        f"DNS.2 = *.{domain}\n",
        encoding="utf-8",
    )
    try:
        # openssl req -new -nodes -newkey rsa:2048 -subj "/CN=mininode.internal" -keyout certs.private/tls.key -out certs.private/tls.csr
        run([
            "openssl", "req", "-new", "-nodes",
            "-newkey", "rsa:2048",
            "-subj", f"/CN={domain}",
            "-keyout", str(tls_private_key_path),
            "-out", str(csr_path),
        ])
        # Always store the OpenSSL serial file in CERTS_DIR so signing with an external read-only CA works.
        run([
            "openssl", "x509", "-req",
            "-in", str(csr_path),
            "-CA", str(ca_certificate_path),
            "-CAkey", str(ca_private_key_path),
            "-CAserial", str(serial_path),
            "-CAcreateserial",
            "-out", str(tls_certificate_path),
            "-days", "825",
            "-sha256",
            "-extfile", str(extensions_path),
        ])
    finally:
        csr_path.unlink(missing_ok=True)
        extensions_path.unlink(missing_ok=True)


def ensure_pki(domain: str, force_renew: bool = False) -> tuple[Path, Path, Path, Path]:
    """Create or reuse a local Root CA and wildcard leaf certificate for `domain`.

    Args:
        domain: Base domain configured in `public_domain` (e.g., `mininode.internal`).
        force_renew: If True, overwrite existing CA and leaf keypairs.

    Returns:
        Paths to the CA certificate, CA private key, TLS certificate, and TLS private key.
    """
    CERTS_DIR.mkdir(parents=True, exist_ok=True)
    ca_private_key_path = CERTS_DIR / "ca.key"
    ca_certificate_path = CERTS_DIR / "ca.crt"
    tls_private_key_path = CERTS_DIR / "tls.key"
    tls_certificate_path = CERTS_DIR / "tls.crt"

    # 1. Generate a 10-year self-signed Root CA if missing, lacking strict CA extensions, or renewal is requested.
    ca_missing_or_invalid = (
        not ca_private_key_path.exists()
        or not ca_certificate_path.exists()
        or not ca_certificate_has_required_extensions(ca_certificate_path)
    )
    ca_regenerated = force_renew or ca_missing_or_invalid
    if ca_regenerated:
        print("[INFO] Generating private Root CA...", flush=True)
        # openssl req -x509 -new -nodes -newkey rsa:4096 -sha256 -days 3650 -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" -addext "subjectKeyIdentifier=hash" -subj "/CN=EUCAIM Mini-Node Private Root CA (mininode.internal)" -keyout certs.private/ca.key -out certs.private/ca.crt
        run([
            "openssl", "req", "-x509", "-new", "-nodes",
            "-newkey", "rsa:4096", "-sha256", "-days", "3650",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            "-addext", "subjectKeyIdentifier=hash",
            "-subj", f"/CN=EUCAIM Mini-Node Private Root CA ({domain})",
            "-keyout", str(ca_private_key_path),
            "-out", str(ca_certificate_path),
        ])

    # 2. Generate a leaf certificate signed by the Root CA with SANs for both
    #    the apex domain and all first-level subdomains (auth.*, harbor.*, etc.).
    leaf_missing_or_mismatched = (
        not tls_private_key_path.exists()
        or not tls_certificate_path.exists()
        or not leaf_certificate_matches_domain(tls_certificate_path, domain)
    )
    if ca_regenerated or leaf_missing_or_mismatched:
        print(f"[INFO] Generating TLS certificate for {domain}...", flush=True)
        _sign_leaf_certificate(
            domain,
            ca_certificate_path,
            ca_private_key_path,
            tls_certificate_path,
            tls_private_key_path,
        )

    return ca_certificate_path, ca_private_key_path, tls_certificate_path, tls_private_key_path


def resolve_pki(
    domain: str,
    tls_config=None,
    force_renew: bool = False,
) -> tuple[Path | None, Path | None, Path | None]:
    """Resolve CA and leaf certificate paths for local-CA, existing-CA, or ACME modes.

    Never overwrites user-supplied CA or leaf certificate files.
    Returns `(ca_certificate_path, tls_certificate_path, tls_private_key_path)`.
    """
    if tls_config is None or (
        not tls_config.ca_cert_path
        and not tls_config.tls_cert_path
        and not tls_config.acme_enabled
    ):
        ca_crt, _, tls_crt, tls_key = ensure_pki(domain, force_renew=force_renew)
        return ca_crt, tls_crt, tls_key

    # Case: ACME server manages leaf certificates via cert-manager.
    if tls_config.acme_enabled:
        ca_crt = None
        if tls_config.ca_cert_path:
            ca_crt = validate_existing_ca_file(resolve_config_path(tls_config.ca_cert_path))
        return ca_crt, None, None

    # Case: Pre-issued leaf certificate and key (optional existing CA for trust).
    if tls_config.tls_cert_path:
        ca_crt = None
        if tls_config.ca_cert_path:
            ca_crt = validate_existing_ca_file(resolve_config_path(tls_config.ca_cert_path))
        tls_crt = resolve_config_path(tls_config.tls_cert_path)
        tls_key = resolve_config_path(tls_config.tls_key_path)
        if not tls_crt.is_file() or tls_crt.stat().st_size == 0:
            print(f"Error: Configured TLS certificate file not found or empty: {tls_crt}", file=sys.stderr)
            sys.exit(1)
        if not tls_key.is_file() or tls_key.stat().st_size == 0:
            print(f"Error: Configured TLS private key file not found or empty: {tls_key}", file=sys.stderr)
            sys.exit(1)
        if force_renew:
            print("[INFO] Using external CA/leaf certificate files; --force-renew-tls will not overwrite them.", flush=True)
        if not leaf_certificate_matches_domain(tls_crt, domain):
            print(
                f"[WARN] Configured TLS certificate ({tls_crt}) may not cover '{domain}' and '*.{domain}'.",
                file=sys.stderr,
                flush=True,
            )
        return ca_crt, tls_crt, tls_key

    # Case: Existing CA certificate + CA private key signs local wildcard leaf certs in CERTS_DIR.
    ca_crt = validate_existing_ca_file(resolve_config_path(tls_config.ca_cert_path))
    ca_key = resolve_config_path(tls_config.ca_key_path)
    if not ca_key.is_file() or ca_key.stat().st_size == 0:
        print(f"Error: Configured CA private key file not found or empty: {ca_key}", file=sys.stderr)
        sys.exit(1)

    CERTS_DIR.mkdir(parents=True, exist_ok=True)
    tls_crt = CERTS_DIR / "tls.crt"
    tls_key = CERTS_DIR / "tls.key"
    leaf_missing_or_mismatched = (
        not tls_key.exists()
        or not tls_crt.exists()
        or not leaf_certificate_matches_domain(tls_crt, domain)
    )
    if force_renew or leaf_missing_or_mismatched:
        print(f"[INFO] Signing TLS certificate for {domain} using existing CA ({ca_crt})...", flush=True)
        _sign_leaf_certificate(domain, ca_crt, ca_key, tls_crt, tls_key)
    return ca_crt, tls_crt, tls_key


def install_host_trust_store(ca_certificate_path: Path) -> None:
    """Install one or more CA certificates from `ca_certificate_path` into the Ubuntu/Debian trust bundle."""
    print("[INFO] Installing CA certificate(s) in the host trust store (sudo may prompt)...", flush=True)
    pem_blocks = extract_pem_certificates(ca_certificate_path.read_text(encoding="utf-8", errors="ignore"))
    if not pem_blocks:
        print(f"Error: No PEM certificates found in {ca_certificate_path}", file=sys.stderr)
        sys.exit(1)

    # Clean up any extra chain certificate files left by a previous chain with more entries.
    run(["sudo", "sh", "-c", "rm -f /usr/local/share/ca-certificates/mininode-ca-*.crt"])

    for index, pem_block in enumerate(pem_blocks):
        target_path = (
            CA_SYSTEM_PATH
            if index == 0
            else CA_SYSTEM_PATH.with_name(f"mininode-ca-{index}.crt")
        )
        run(["sudo", "tee", str(target_path)], input_text=f"{pem_block}\n")

    # sudo update-ca-certificates
    run(["sudo", "update-ca-certificates"])


def update_host_etc_hosts(target_ip: str, domain: str) -> None:
    """Idempotently map `domain` and its subdomains to `target_ip` in `/etc/hosts`."""
    print(f"[INFO] Mapping {domain} to {target_ip} in host /etc/hosts (sudo may prompt)...", flush=True)
    hosts_path = Path("/etc/hosts")
    hosts_entry = f"{target_ip} {domain} auth.{domain} harbor.{domain} {HOSTS_MARKER}\n"
    lines = [
        line for line in hosts_path.read_text(encoding="utf-8").splitlines(keepends=True)
        if HOSTS_MARKER not in line and f" {domain}" not in line
    ]
    lines.append(hosts_entry)
    run(["sudo", "tee", "/etc/hosts"], input_text="".join(lines))


def update_minikube_etc_hosts(target_ip: str, domain: str) -> None:
    """Idempotently map `domain` and its subdomains inside the Minikube node's `/etc/hosts`."""
    print(f"[INFO] Mapping {domain} to {target_ip} in Minikube /etc/hosts...", flush=True)
    # Rewrite the mounted file contents in place; avoid sed -i's rename and avoid
    # piping host stdin through minikube ssh (which can block at sudo/SSH).
    remote_command = (
        "sudo sh -c \"(grep -vF '# mini-node-private-domain' /etc/hosts "
        f"| grep -vF ' {domain}' || true) > /tmp/mini-node-hosts && "
        f"printf '%s\\n' '{target_ip} {domain} auth.{domain} harbor.{domain} {HOSTS_MARKER}' "
        ">> /tmp/mini-node-hosts && cat /tmp/mini-node-hosts > /etc/hosts\""
    )
    run(["minikube", "ssh", remote_command])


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
    """Combine the host system CA bundle with all certificates in `ca_certificate_path`."""
    ca_certs = extract_pem_certificates(ca_certificate_path.read_text(encoding="utf-8", errors="ignore"))
    if not ca_certs:
        return f"{ca_certificate_path.read_text(encoding='utf-8').strip()}\n"
    for candidate_path in SYSTEM_CA_BUNDLE_CANDIDATES:
        if candidate_path.is_file():
            system_bundle_text = candidate_path.read_text(encoding="utf-8", errors="ignore").strip()
            existing_certs = set(extract_pem_certificates(system_bundle_text))
            missing_certs = [cert for cert in ca_certs if cert not in existing_certs]
            if not missing_certs:
                return f"{system_bundle_text}\n"
            return f"{system_bundle_text}\n" + "\n".join(missing_certs) + "\n"
    return "\n".join(ca_certs) + "\n"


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


def _build_k3s_coredns_server_block(cluster_ip: str, domain: str) -> str:
    """Build a dedicated CoreDNS server block for `domain` compatible with k3s `coredns-custom`."""
    return (
        f"{domain}:53 {{\n"
        f"    errors\n"
        f"    cache 30\n"
        f"    hosts {{\n"
        f"        {cluster_ip} {domain}\n"
        f"        {cluster_ip} auth.{domain}\n"
        f"        {cluster_ip} harbor.{domain}\n"
        f"        fallthrough\n"
        f"    }}\n"
        f"    forward . /etc/resolv.conf\n"
        f"}}\n"
    )


def _strip_duplicate_bare_hosts_blocks(corefile: str) -> str:
    """Remove bare `hosts { ... }` blocks when a file-backed `hosts <file> { ... }` block is present."""
    if not re.search(r"(?ms)^[ \t]*hosts\s+[^\s{]+\s*\{.*?^[ \t]*\}\n?", corefile):
        return corefile
    return re.sub(r"(?ms)^[ \t]*hosts\s*\{.*?^[ \t]*\}\n?", "", corefile)


def _merge_corefile_hosts(corefile: str, cluster_ip: str, domain: str) -> str | None:
    """Merge managed domain entries into a single `hosts` block in a standard Corefile."""
    managed_hostnames = {domain, f"auth.{domain}", f"harbor.{domain}"}
    host_blocks = list(re.finditer(r"(?ms)^([ \t]*)hosts(?:\s+([^\s{]+))?\s*\{(.*?)^[ \t]*\}\n?", corefile))

    hosts_file = None
    directive_lines = []
    existing_entries = []
    block_indent = None

    for block in host_blocks:
        if block_indent is None:
            block_indent = block.group(1)
        if hosts_file is None and block.group(2):
            hosts_file = block.group(2)
        for line in block.group(3).splitlines():
            entry = line.strip()
            if not entry:
                continue
            parts = entry.split()
            keyword = parts[0].lower()
            if keyword == "fallthrough":
                continue
            if keyword in {"ttl", "reload", "no_reverse"} or len(parts) < 2:
                if entry not in directive_lines:
                    directive_lines.append(entry)
                continue
            if any(hostname in managed_hostnames for hostname in parts[1:]):
                continue
            if entry not in existing_entries:
                existing_entries.append(entry)

    for hostname in (domain, f"auth.{domain}", f"harbor.{domain}"):
        entry = f"{cluster_ip} {hostname}"
        if entry not in existing_entries:
            existing_entries.append(entry)

    stripped_corefile = corefile
    for block in reversed(host_blocks):
        stripped_corefile = stripped_corefile[:block.start()] + stripped_corefile[block.end():]

    kubernetes_match = re.search(r"(?m)^([ \t]*)kubernetes\b", stripped_corefile)
    ready_match = re.search(r"(?m)^([ \t]*)ready\r?\n", stripped_corefile)
    if kubernetes_match:
        insert_index = kubernetes_match.start()
        indent = block_indent if block_indent is not None else kubernetes_match.group(1)
    elif ready_match:
        insert_index = ready_match.end()
        indent = block_indent if block_indent is not None else ready_match.group(1)
    else:
        return None

    header = f"{indent}hosts {hosts_file} {{\n" if hosts_file else f"{indent}hosts {{\n"
    unified_hosts_block = (
        header
        + "".join(f"{indent}    {directive}\n" for directive in directive_lines)
        + "".join(f"{indent}    {entry}\n" for entry in existing_entries)
        + f"{indent}    fallthrough\n"
        + f"{indent}}}\n"
    )
    return stripped_corefile[:insert_index] + unified_hosts_block + stripped_corefile[insert_index:]


def configure_coredns_hosts(cluster_ip: str, domain: str) -> None:
    """Configure in-cluster DNS for `domain` (using `coredns-custom` on k3s or merging `Corefile` `hosts`)."""
    print("[INFO] Configuring in-cluster DNS...", flush=True)
    command_result = run_kubectl(["get", "configmap", "coredns", "-n", "kube-system", "-o", "json"], check=False)
    if command_result.returncode != 0:
        return
    config_map = json.loads(command_result.stdout)
    original_corefile = config_map.get("data", {}).get("Corefile", "")

    if "import /etc/coredns/custom/*.server" in original_corefile:
        needs_restart = False
        repaired_corefile = _strip_duplicate_bare_hosts_blocks(original_corefile)
        if repaired_corefile != original_corefile:
            config_map["data"]["Corefile"] = repaired_corefile
            run_kubectl(["apply", "-f", "-"], input_text=json.dumps(prepare_manifest_for_apply(config_map)))
            needs_restart = True

        custom_cm_result = run_kubectl(
            ["get", "configmap", "coredns-custom", "-n", "kube-system", "-o", "json"],
            check=False,
        )
        if custom_cm_result.returncode == 0:
            custom_cm = json.loads(custom_cm_result.stdout)
        else:
            custom_cm = {
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"name": "coredns-custom", "namespace": "kube-system"},
                "data": {},
            }
        custom_data = custom_cm.setdefault("data", {})
        server_block = _build_k3s_coredns_server_block(cluster_ip, domain)
        if custom_data.get("mininode.server") != server_block:
            custom_data["mininode.server"] = server_block
            run_kubectl(["apply", "-f", "-"], input_text=json.dumps(prepare_manifest_for_apply(custom_cm)))
            needs_restart = True

        if needs_restart:
            run_kubectl(["rollout", "restart", "deployment/coredns", "-n", "kube-system"], check=False)
            run_kubectl(["rollout", "status", "deployment/coredns", "-n", "kube-system", "--timeout=120s"], check=False)
        return

    corefile = _merge_corefile_hosts(original_corefile, cluster_ip, domain)
    if corefile is None:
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
                "metadata": {
                    "name": secret_name,
                    "namespace": namespace,
                    "annotations": {MANAGED_BY_ANNOTATION: MANAGED_BY_VALUE},
                },
                "type": "kubernetes.io/tls",
                "data": {"tls.crt": certificate_base64, "tls.key": private_key_base64},
            }
            # Shell equivalent: kubectl apply -f - < tls-secret.json
            run_kubectl(["apply", "-f", "-"], input_text=json.dumps(secret_object), check=False)


def cert_manager_is_installed() -> bool:
    """Return True if cert-manager CRDs (`ClusterIssuer`) are installed in the cluster."""
    return run_kubectl(["get", "crd", "clusterissuers.cert-manager.io"], check=False).returncode == 0


def _delete_cert_manager_children(namespace: str, cert_name: str) -> None:
    """Delete CertificateRequest, Order, and Challenge objects belonging to `cert_name`."""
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
            if item_name.startswith(cert_name):
                run_kubectl(
                    ["delete", resource_kind, item_name, "-n", namespace, "--ignore-not-found=true"],
                    check=False,
                )


def configure_acme_cluster_issuer(
    acme_config,
    ca_certificate_path: Path | None,
    default_email: str = "",
    use_gateway_api: bool = False,
) -> str:
    """Create or update a cert-manager `ClusterIssuer` for a custom ACME server and return its name."""
    issuer_name = acme_config.effective_issuer_name
    if not cert_manager_is_installed():
        print(
            "Error: cert-manager CRDs are not installed in the cluster. "
            "Install cert-manager before using `private_tls.acme`.",
            file=sys.stderr,
        )
        sys.exit(1)

    if not acme_config.server:
        check_result = run_kubectl(["get", "clusterissuer", issuer_name], check=False)
        if check_result.returncode != 0:
            print(
                f"[WARN] Pre-existing ClusterIssuer '{issuer_name}' was not found yet; "
                "ensure it is created so cert-manager can issue certificates.",
                flush=True,
            )
        else:
            print(f"[INFO] Using existing ClusterIssuer '{issuer_name}' for ACME certificates...", flush=True)
        return issuer_name

    print(f"[INFO] Configuring ACME ClusterIssuer '{issuer_name}' ({acme_config.server})...", flush=True)

    if acme_config.eab_key_id and acme_config.eab_hmac_key:
        eab_secret = {
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": {
                "name": f"{issuer_name}-eab",
                "namespace": "cert-manager",
            },
            "type": "Opaque",
            "data": {
                "secret": base64.b64encode(acme_config.eab_hmac_key.encode("utf-8")).decode("ascii"),
            },
        }
        run_kubectl(["apply", "-f", "-"], input_text=json.dumps(eab_secret))

    acme_spec: dict = {
        "server": acme_config.server,
        "privateKeySecretRef": {"name": f"{issuer_name}-account-key"},
    }
    email = acme_config.email or (default_email or "").strip()
    if email:
        acme_spec["email"] = email

    if acme_config.skip_tls_verify:
        acme_spec["skipTLSVerify"] = True
    elif not acme_config.use_system_ca:
        bundle_path = (
            validate_existing_ca_file(resolve_config_path(acme_config.ca_bundle_path))
            if acme_config.ca_bundle_path
            else ca_certificate_path
        )
        if bundle_path is not None:
            acme_spec["caBundle"] = base64.b64encode(bundle_path.read_bytes()).decode("ascii")

    if acme_config.eab_key_id:
        eab_spec: dict = {
            "keyID": acme_config.eab_key_id,
            "keySecretRef": {"name": f"{issuer_name}-eab", "key": "secret"},
        }
        if acme_config.eab_key_algorithm:
            eab_spec["keyAlgorithm"] = acme_config.eab_key_algorithm
        acme_spec["externalAccountBinding"] = eab_spec

    if use_gateway_api and not acme_config.ingress_class:
        acme_spec["solvers"] = [{
            "http01": {
                "gatewayHTTPRoute": {
                    "parentRefs": [{
                        "name": "main-gateway",
                        "namespace": "default",
                        "kind": "Gateway",
                    }],
                },
            },
        }]
    else:
        acme_spec["solvers"] = [{
            "http01": {
                "ingress": {
                    "ingressClassName": acme_config.ingress_class or "nginx",
                },
            },
        }]

    issuer_manifest = {
        "apiVersion": "cert-manager.io/v1",
        "kind": "ClusterIssuer",
        "metadata": {"name": issuer_name},
        "spec": {"acme": acme_spec},
    }
    run_kubectl(["apply", "-f", "-"], input_text=json.dumps(issuer_manifest))

    last_message = ""
    for _ in range(15):
        status_result = run_kubectl(["get", "clusterissuer", issuer_name, "-o", "json"], check=False)
        if status_result.returncode == 0:
            conditions = json.loads(status_result.stdout).get("status", {}).get("conditions", [])
            ready_condition = next((c for c in conditions if c.get("type") == "Ready"), None)
            if ready_condition:
                last_message = ready_condition.get("message", "")
                if ready_condition.get("status") == "True":
                    print(f"[OK] ACME ClusterIssuer '{issuer_name}' is Ready.", flush=True)
                    return issuer_name
        time.sleep(3)

    detail = f": {last_message}" if last_message else ""
    print(f"[WARN] ClusterIssuer '{issuer_name}' is not Ready yet{detail}", flush=True)
    return issuer_name


def configure_acme_ingresses_and_certificates(
    issuer_name: str,
    domain: str,
    force_renew: bool = False,
) -> None:
    """Point TLS Ingresses and standalone Certificates at `issuer_name` and wait for issuance."""
    print(f"[INFO] Configuring TLS Ingresses and Certificates to use ClusterIssuer '{issuer_name}'...", flush=True)
    target_domains = {domain, f"*.{domain}"}

    namespaces_result = run_kubectl(["get", "namespaces", "-o", "json"])
    namespaces = [item["metadata"]["name"] for item in json.loads(namespaces_result.stdout).get("items", [])]
    had_tls_targets = False

    for namespace in namespaces:
        secret_names: set[str] = set()
        ingress_result = run_kubectl(["get", "ingress", "-n", namespace, "-o", "json"], check=False)
        if ingress_result.returncode == 0:
            for ingress in json.loads(ingress_result.stdout).get("items", []):
                tls_entries = ingress.get("spec", {}).get("tls", [])
                if not tls_entries:
                    continue
                had_tls_targets = True
                for tls_entry in tls_entries:
                    if tls_entry.get("secretName"):
                        secret_names.add(tls_entry["secretName"])
                annotations = ingress.setdefault("metadata", {}).setdefault("annotations", {})
                if annotations.get("cert-manager.io/cluster-issuer") != issuer_name:
                    annotations["cert-manager.io/cluster-issuer"] = issuer_name
                    run_kubectl(
                        ["apply", "-f", "-"],
                        input_text=json.dumps(prepare_manifest_for_apply(ingress)),
                        check=False,
                    )

        for secret_name in secret_names:
            secret_result = run_kubectl(["get", "secret", secret_name, "-n", namespace, "-o", "json"], check=False)
            if secret_result.returncode != 0:
                continue
            secret_annotations = json.loads(secret_result.stdout).get("metadata", {}).get("annotations", {})
            if (
                force_renew
                or secret_annotations.get(MANAGED_BY_ANNOTATION) == MANAGED_BY_VALUE
                or secret_annotations.get("cert-manager.io/issuer-name") != issuer_name
            ):
                run_kubectl(["delete", "secret", secret_name, "-n", namespace, "--ignore-not-found=true"], check=False)

        certs_result = run_kubectl(["get", "certificate.cert-manager.io", "-n", namespace, "-o", "json"], check=False)
        if certs_result.returncode != 0:
            continue
        for certificate in json.loads(certs_result.stdout).get("items", []):
            metadata = certificate.get("metadata", {})
            cert_name = metadata.get("name", "")
            spec = certificate.get("spec", {})
            cert_secret = spec.get("secretName", "")
            cert_domains = set(spec.get("dnsNames", []))
            if cert_secret not in secret_names and not (cert_domains & target_domains):
                continue
            had_tls_targets = True

            current_issuer = spec.get("issuerRef", {}).get("name", "")
            owned_by_ingress = any(
                ref.get("kind") == "Ingress" for ref in metadata.get("ownerReferences", [])
            )

            if owned_by_ingress:
                if current_issuer != issuer_name or force_renew:
                    run_kubectl(
                        ["delete", "certificate.cert-manager.io", cert_name, "-n", namespace, "--ignore-not-found=true"],
                        check=False,
                    )
                    _delete_cert_manager_children(namespace, cert_name)
            else:
                if current_issuer != issuer_name:
                    spec["issuerRef"] = {"name": issuer_name, "kind": "ClusterIssuer"}
                    run_kubectl(
                        ["apply", "-f", "-"],
                        input_text=json.dumps(prepare_manifest_for_apply(certificate)),
                        check=False,
                    )
                    _delete_cert_manager_children(namespace, cert_name)
                if force_renew:
                    if cert_secret and cert_secret not in secret_names:
                        run_kubectl(
                            ["delete", "secret", cert_secret, "-n", namespace, "--ignore-not-found=true"],
                            check=False,
                        )
                    _delete_cert_manager_children(namespace, cert_name)

    # Wait up to 120s for all Certificates using this ClusterIssuer to report Ready=True.
    wait_start = time.time()
    ingress_shim_grace_deadline = wait_start + 20
    deadline = wait_start + 120
    not_ready: list[str] = []
    while True:
        all_certs_result = run_kubectl(["get", "certificate.cert-manager.io", "-A", "-o", "json"], check=False)
        if all_certs_result.returncode != 0:
            break
        managed_certs = [
            cert for cert in json.loads(all_certs_result.stdout).get("items", [])
            if cert.get("spec", {}).get("issuerRef", {}).get("name") == issuer_name
        ]
        if not managed_certs:
            if had_tls_targets and time.time() < ingress_shim_grace_deadline:
                time.sleep(2)
                continue
            return
        not_ready = []
        for cert in managed_certs:
            ns = cert.get("metadata", {}).get("namespace", "")
            name = cert.get("metadata", {}).get("name", "")
            conditions = cert.get("status", {}).get("conditions", [])
            ready_cond = next((c for c in conditions if c.get("type") == "Ready"), None)
            if not ready_cond or ready_cond.get("status") != "True":
                msg = ready_cond.get("message", "pending") if ready_cond else "pending"
                not_ready.append(f"{ns}/{name} ({msg})")
        if not not_ready:
            print(f"[OK] All {len(managed_certs)} ACME Certificate(s) are Ready.", flush=True)
            return
        if time.time() >= deadline:
            break
        time.sleep(5)

    if not_ready:
        print(
            "[WARN] Some ACME Certificate(s) are not Ready yet: "
            + "; ".join(not_ready)
            + ". Inspect with: kubectl describe certificate,order,challenge -A",
            flush=True,
        )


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
                "set -e; "
                "SRC=$(find /opt/java/openjdk/jre/lib/security /opt/java /usr/lib/jvm -name cacerts 2>/dev/null | head -n 1); "
                "test -n \"$SRC\"; "
                "cp \"$SRC\" /cacerts-out/cacerts; "
                "for ALIAS in $(keytool -list -keystore /cacerts-out/cacerts -storepass changeit 2>/dev/null "
                "| sed -n 's/^\\(mininode-ca\\),.*/\\1/p; s/^\\(mininode-ca-[0-9][0-9]*\\),.*/\\1/p'); do "
                "keytool -delete -noprompt -alias \"$ALIAS\" -keystore /cacerts-out/cacerts -storepass changeit 2>/dev/null || true; "
                "done; "
                "rm -rf /tmp/mininode-ca-certs && mkdir -p /tmp/mininode-ca-certs; "
                "IDX=0; IN_CERT=0; OUT=\"\"; "
                "while IFS= read -r LINE || [ -n \"$LINE\" ]; do "
                "LINE=$(printf '%s' \"$LINE\" | tr -d '\\r'); "
                "case \"$LINE\" in "
                "\"-----BEGIN CERTIFICATE-----\") "
                "IN_CERT=1; OUT=\"/tmp/mininode-ca-certs/ca-${IDX}.crt\"; printf '%s\\n' \"$LINE\" > \"$OUT\";; "
                "\"-----END CERTIFICATE-----\") "
                "if [ \"$IN_CERT\" -eq 1 ]; then printf '%s\\n' \"$LINE\" >> \"$OUT\"; IN_CERT=0; IDX=$((IDX + 1)); fi;; "
                "*) if [ \"$IN_CERT\" -eq 1 ]; then printf '%s\\n' \"$LINE\" >> \"$OUT\"; fi;; "
                "esac; "
                "done < /ca/ca.crt; "
                "test \"$IDX\" -gt 0; "
                "I=0; "
                "while [ \"$I\" -lt \"$IDX\" ]; do "
                "if [ \"$I\" -eq 0 ]; then ALIAS=\"mininode-ca\"; else ALIAS=\"mininode-ca-${I}\"; fi; "
                "keytool -importcert -noprompt -trustcacerts -alias \"$ALIAS\" "
                "-file \"/tmp/mininode-ca-certs/ca-${I}.crt\" -keystore /cacerts-out/cacerts -storepass changeit; "
                "I=$((I + 1)); "
                "done"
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
                        r"^([ \t]*)subPath:\s*ca\.crt\s*$",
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
                            r"^([ \t]*)(- name: SSL_CERT_FILE\s*\n[ \t]*value: \S+)",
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


def prepare_private_tls(
    domain: str,
    kubeapiserver_ip: str = "",
    is_minikube: bool = True,
    force_renew: bool = False,
    tls_config=None,
) -> Path | None:
    """Resolve or create PKI and configure host/Minikube CA trust and DNS before `install(flavor)`."""
    normalized_domain = (domain or "").strip()
    if not normalized_domain:
        print("Error: `public_domain` is empty in configuration file.", file=sys.stderr)
        sys.exit(1)

    if not is_minikube:
        warn_if_k8s_mode_on_minikube(kubeapiserver_ip)

    cluster_ip = get_cluster_ip(kubeapiserver_ip, is_minikube)
    print(f"[INFO] Preparing private TLS for {normalized_domain} at {cluster_ip}...", flush=True)

    ca_certificate_path, _, _ = resolve_pki(
        normalized_domain,
        tls_config=tls_config,
        force_renew=force_renew,
    )
    if ca_certificate_path is not None:
        install_host_trust_store(ca_certificate_path)

    manage_dns = getattr(tls_config, "manage_dns", True) if tls_config is not None else True
    if manage_dns:
        update_host_etc_hosts(cluster_ip, normalized_domain)
        if is_minikube:
            update_minikube_etc_hosts(cluster_ip, normalized_domain)

    if ca_certificate_path is not None:
        print(f"[OK] Prepared private TLS for '{normalized_domain}' ({cluster_ip}) using CA {ca_certificate_path}", flush=True)
    else:
        print(f"[OK] Prepared ACME TLS configuration for '{normalized_domain}' ({cluster_ip}) using system CAs", flush=True)
    return ca_certificate_path


def configure_cluster_private_tls(
    domain: str,
    kubeapiserver_ip: str = "",
    is_minikube: bool = True,
    force_renew: bool = False,
    tls_config=None,
    default_email: str = "",
    use_gateway_api: bool = False,
    force_renew_acme: bool = False,
) -> Path | None:
    """Configure OIDC CA, CoreDNS, Ingress TLS (static or ACME), and workload CA trust after `install(flavor)`."""
    normalized_domain = (domain or "").strip()
    if not normalized_domain:
        print("Error: `public_domain` is empty in configuration file.", file=sys.stderr)
        sys.exit(1)

    if not is_minikube:
        warn_if_k8s_mode_on_minikube(kubeapiserver_ip)

    configure_kubectl_prefix(is_minikube)
    cluster_ip = get_cluster_ip(kubeapiserver_ip, is_minikube)

    ca_certificate_path, tls_certificate_path, tls_private_key_path = resolve_pki(
        normalized_domain,
        tls_config=tls_config,
        force_renew=force_renew,
    )
    ca_sha256 = (
        hashlib.sha256(ca_certificate_path.read_bytes()).hexdigest()
        if ca_certificate_path is not None
        else None
    )
    print(f"[INFO] Applying private TLS configuration for {normalized_domain}...", flush=True)

    if ca_certificate_path is not None and ca_sha256 is not None:
        if is_minikube:
            configure_minikube_apiserver_oidc_ca(ca_certificate_path, ca_sha256)
        else:
            print(
                f"[INFO] Production --k8s mode: copy {ca_certificate_path} to your control-plane nodes "
                "and pass --oidc-ca-file=/etc/kubernetes/pki/oidc-ca.crt to kube-apiserver.",
                flush=True,
            )

    manage_dns = getattr(tls_config, "manage_dns", True) if tls_config is not None else True
    if manage_dns:
        configure_coredns_hosts(cluster_ip, normalized_domain)

    if tls_config is not None and tls_config.acme_enabled:
        issuer_name = configure_acme_cluster_issuer(
            tls_config.acme,
            ca_certificate_path,
            default_email=default_email,
            use_gateway_api=use_gateway_api,
        )
        configure_acme_ingresses_and_certificates(
            issuer_name,
            normalized_domain,
            force_renew=(force_renew or force_renew_acme),
        )
    else:
        apply_tls_secrets_and_ingresses(tls_certificate_path, tls_private_key_path, normalized_domain)

    if ca_certificate_path is not None and ca_sha256 is not None:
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

        print(f"[OK] Configured cluster TLS and CA trust stores for '{normalized_domain}'", flush=True)
        print(
            f"[INFO] Browser setup: import {ca_certificate_path} into your browser's Authorities store to avoid TLS warnings.",
            flush=True,
        )
    else:
        print(
            "[INFO] private_tls.ca_cert_path is not set: skipped host/pod CA trust injection. "
            "If this ACME server issues certificates from an untrusted/private CA, set private_tls.ca_cert_path.",
            flush=True,
        )
        print(f"[OK] Configured ACME cluster TLS for '{normalized_domain}'", flush=True)
    return ca_certificate_path
