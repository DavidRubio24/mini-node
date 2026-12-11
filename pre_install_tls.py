#!/usr/bin/env python3
"""Pre-installation PKI and local DNS setup for private/internal mini-node domains.

When `public_domain` in `config.private.yaml` uses a non-public TLD (such as
`mininode.internal` or `*.localdomain`), public Certificate Authorities like
Let's Encrypt cannot validate or issue certificates for it.

Run this script BEFORE `install.py` to:
1. Generate a persistent local Root CA (`certs.private/ca.crt`, `certs.private/ca.key`)
   and a wildcard leaf certificate (`certs.private/tls.crt`, `certs.private/tls.key`)
   covering `<public_domain>` and `*.<public_domain>`.
2. Install the Root CA into the host OS trust store (`/usr/local/share/ca-certificates/`)
   so host tools (`curl`, `python3`, `kubectl`, `helm`) trust the domain during setup.
3. Configure `/etc/hosts` entries on both the host machine and the Minikube VM
   so `<public_domain>`, `auth.<public_domain>`, and `harbor.<public_domain>`
   resolve to the cluster Ingress IP.

Usage:
    python3 pre_install_tls.py
    python3 pre_install_tls.py --config config.private.yaml --mode minikube
    python3 pre_install_tls.py --force-renew
"""

import argparse
import subprocess
import sys
from pathlib import Path
import yaml

REPO_DIR = Path(__file__).resolve().parent
CERTS_DIR = REPO_DIR / "certs.private"
CA_SYSTEM_PATH = Path("/usr/local/share/ca-certificates/mininode-ca.crt")
HOSTS_MARKER = "# mini-node-private-domain"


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


def load_config(config_path: Path) -> dict:
    """Load and validate the user's private configuration YAML file."""
    if not config_path.exists():
        print(
            f"Error: {config_path} not found. Copy config.yaml to {config_path.name} and configure it first.",
            file=sys.stderr,
        )
        sys.exit(1)
    return yaml.safe_load(config_path.read_text(encoding="utf-8")) or {}


def is_minikube_environment(configuration: dict) -> bool:
    """Return True if configuration or active tooling points to a Minikube cluster."""
    ip_address = (configuration.get("kubeapiserver_ip") or "").strip()
    if ip_address.startswith("192.168.49."):
        return True
    kubectl_context_result = run(["kubectl", "config", "current-context"], check=False)
    if kubectl_context_result.returncode == 0 and kubectl_context_result.stdout.strip() == "minikube":
        return True
    return run(["minikube", "status"], check=False).returncode == 0


def detect_minikube(mode: str | None, configuration: dict) -> bool:
    """Determine whether the target deployment is Minikube or an external Kubernetes cluster."""
    if mode == "minikube":
        return True
    if mode == "k8s":
        if is_minikube_environment(configuration):
            print(
                "[WARN] --mode k8s was specified, but a Minikube cluster was detected. "
                "Minikube-specific steps (Minikube /etc/hosts and kube-apiserver OIDC CA configuration) "
                "will be skipped; re-run with `--mode minikube` or omit `--mode` for Minikube.",
                file=sys.stderr,
                flush=True,
            )
        return False
    return is_minikube_environment(configuration)


def get_cluster_ip(configuration: dict, is_minikube: bool) -> str:
    """Resolve the IP address where the Ingress controller accepts HTTPS traffic."""
    if is_minikube:
        command_result = run(["minikube", "ip"], check=False)
        if command_result.returncode == 0 and command_result.stdout.strip():
            return command_result.stdout.strip()
    configured_ip = (configuration.get("kubeapiserver_ip") or "").strip()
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
        csr_path = CERTS_DIR / "tls.csr"
        extensions_path = CERTS_DIR / "tls.ext"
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
        # openssl req -new -nodes -newkey rsa:2048 -subj "/CN=mininode.internal" -keyout certs.private/tls.key -out certs.private/tls.csr    # replace mininode.internal with the configured domain
        run([
            "openssl", "req", "-new", "-nodes",
            "-newkey", "rsa:2048",
            "-subj", f"/CN={domain}",
            "-keyout", str(tls_private_key_path),
            "-out", str(csr_path),
        ])
        # openssl x509 -req -in certs.private/tls.csr -CA certs.private/ca.crt -CAkey certs.private/ca.key -CAcreateserial -out certs.private/tls.crt -days 825 -sha256 -extfile certs.private/tls.ext
        run([
            "openssl", "x509", "-req",
            "-in", str(csr_path),
            "-CA", str(ca_certificate_path),
            "-CAkey", str(ca_private_key_path),
            "-CAcreateserial",
            "-out", str(tls_certificate_path),
            "-days", "825",
            "-sha256",
            "-extfile", str(extensions_path),
        ])
        csr_path.unlink(missing_ok=True)
        extensions_path.unlink(missing_ok=True)

    return ca_certificate_path, ca_private_key_path, tls_certificate_path, tls_private_key_path


def install_host_trust_store(ca_certificate_path: Path) -> None:
    """Install the Root CA into the Ubuntu/Debian system CA trust bundle."""
    print("[INFO] Installing Root CA in the host trust store (sudo may prompt)...", flush=True)
    # sudo cp certs.private/ca.crt /usr/local/share/ca-certificates/mininode-ca.crt
    run(["sudo", "cp", str(ca_certificate_path), str(CA_SYSTEM_PATH)])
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


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Prepare local private CA, wildcard TLS certificate, and DNS entries before running install.py."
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
    parser.add_argument(
        "--force-renew",
        action="store_true",
        help="Regenerate the local Root CA and leaf certificate even if they already exist.",
    )
    parsed_arguments = parser.parse_args()

    config_path = Path(parsed_arguments.config).resolve()
    configuration = load_config(config_path)
    domain = (configuration.get("public_domain") or "").strip()
    if not domain:
        print("Error: `public_domain` is empty in configuration file.", file=sys.stderr)
        sys.exit(1)

    is_minikube = detect_minikube(parsed_arguments.mode, configuration)
    cluster_ip = get_cluster_ip(configuration, is_minikube)
    print(f"[INFO] Preparing private TLS for {domain} at {cluster_ip}...", flush=True)

    ca_certificate_path, _, _, _ = ensure_pki(domain, force_renew=parsed_arguments.force_renew)
    install_host_trust_store(ca_certificate_path)
    update_host_etc_hosts(cluster_ip, domain)
    if is_minikube:
        update_minikube_etc_hosts(cluster_ip, domain)

    print(f"[OK] Prepared private PKI for '{domain}' ({cluster_ip}) in {CERTS_DIR}")


if __name__ == "__main__":
    main()
