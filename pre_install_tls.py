#!/usr/bin/env python3
"""Pre-installation PKI and local DNS setup for private/internal mini-node domains.

When `public_domain` in `config.private.yaml` uses a non-public TLD (such as
`mininode.internal` or `*.localdomain`), public Certificate Authorities like
Let's Encrypt cannot validate or issue certificates for it.

Run this script BEFORE `install.py` to:
1. Generate a persistent local Root CA (`certs.private/ca.crt`, `certs.private/ca.key`)
   and a wildcard leaf certificate (`certs.private/tls.crt`, `certs.private/tls.key`)
   covering `<public_domain>` and `*.<public_domain>`.
2. Inject the Root CA PEM into `root_crt_pem` inside `config.private.yaml` so
   `install.py` configures Keycloak and platform trust stores with it.
3. Install the Root CA into the host OS trust store (`/usr/local/share/ca-certificates/`)
   so host tools (`curl`, `python3`, `kubectl`, `helm`) trust the domain during setup.
4. Configure `/etc/hosts` entries on both the host machine and the Minikube VM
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


def run(cmd: list[str], input_text: str | None = None, check: bool = True) -> subprocess.CompletedProcess:
    """Execute a subprocess command with captured stdout/stderr."""
    return subprocess.run(
        cmd,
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


def detect_minikube(mode: str | None, cfg: dict) -> bool:
    """Determine whether the target deployment is Minikube or an external Kubernetes cluster."""
    if mode == "minikube":
        return True
    if mode == "k8s":
        return False
    ip = (cfg.get("kubeapiserver_ip") or "").strip()
    if ip.startswith("192.168.49."):
        return True
    return run(["minikube", "status"], check=False).returncode == 0


def get_cluster_ip(cfg: dict, is_minikube: bool) -> str:
    """Resolve the IP address where the Ingress controller accepts HTTPS traffic."""
    if is_minikube:
        res = run(["minikube", "ip"], check=False)
        if res.returncode == 0 and res.stdout.strip():
            return res.stdout.strip()
    raw = (cfg.get("kubeapiserver_ip") or "").strip()
    if raw:
        return raw.split(":")[0]
    return "127.0.0.1"


def ensure_pki(domain: str, force_renew: bool = False) -> tuple[Path, Path, Path, Path]:
    """Create or reuse a local Root CA and wildcard leaf certificate for `domain`.

    Args:
        domain: Base domain configured in `public_domain` (e.g., `mininode.internal`).
        force_renew: If True, overwrite existing CA and leaf keypairs.

    Returns:
        Tuple of `(ca_crt, ca_key, tls_crt, tls_key)` file paths.
    """
    CERTS_DIR.mkdir(parents=True, exist_ok=True)
    ca_key = CERTS_DIR / "ca.key"
    ca_crt = CERTS_DIR / "ca.crt"
    tls_key = CERTS_DIR / "tls.key"
    tls_crt = CERTS_DIR / "tls.crt"

    # 1. Generate a 10-year self-signed Root CA if missing or renewal is requested.
    if force_renew or not ca_key.exists() or not ca_crt.exists():
        run([
            "openssl", "req", "-x509", "-new", "-nodes",
            "-newkey", "rsa:4096", "-sha256", "-days", "3650",
            "-subj", f"/CN=EUCAIM Mini-Node Private Root CA ({domain})",
            "-keyout", str(ca_key),
            "-out", str(ca_crt),
        ])

    # 2. Generate a leaf certificate signed by the Root CA with SANs for both
    #    the apex domain and all first-level subdomains (auth.*, harbor.*, etc.).
    if force_renew or not tls_key.exists() or not tls_crt.exists():
        csr_path = CERTS_DIR / "tls.csr"
        ext_path = CERTS_DIR / "tls.ext"
        ext_path.write_text(
            "authorityKeyIdentifier=keyid,issuer\n"
            "basicConstraints=CA:FALSE\n"
            "keyUsage = digitalSignature, nonRepudiation, keyEncipherment, dataEncipherment\n"
            "subjectAltName = @alt_names\n"
            "[alt_names]\n"
            f"DNS.1 = {domain}\n"
            f"DNS.2 = *.{domain}\n",
            encoding="utf-8",
        )
        run([
            "openssl", "req", "-new", "-nodes",
            "-newkey", "rsa:2048",
            "-subj", f"/CN={domain}",
            "-keyout", str(tls_key),
            "-out", str(csr_path),
        ])
        run([
            "openssl", "x509", "-req",
            "-in", str(csr_path),
            "-CA", str(ca_crt),
            "-CAkey", str(ca_key),
            "-CAcreateserial",
            "-out", str(tls_crt),
            "-days", "825",
            "-sha256",
            "-extfile", str(ext_path),
        ])
        csr_path.unlink(missing_ok=True)
        ext_path.unlink(missing_ok=True)

    return ca_crt, ca_key, tls_crt, tls_key


def sync_root_crt_to_config(config_path: Path, ca_crt: Path) -> None:
    """Write the Root CA PEM certificate into `root_crt_pem` in `config.private.yaml`."""
    data = yaml.safe_load(config_path.read_text(encoding="utf-8")) or {}
    pem = ca_crt.read_text(encoding="utf-8").strip()
    if (data.get("root_crt_pem") or "").strip() != pem:
        data["root_crt_pem"] = pem + "\n"
        config_path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")


def install_host_trust_store(ca_crt: Path) -> None:
    """Install the Root CA into the Ubuntu/Debian system CA trust bundle."""
    run(["sudo", "cp", str(ca_crt), str(CA_SYSTEM_PATH)])
    run(["sudo", "update-ca-certificates"])


def update_host_etc_hosts(target_ip: str, domain: str) -> None:
    """Idempotently map `domain` and its subdomains to `target_ip` in `/etc/hosts`."""
    hosts_path = Path("/etc/hosts")
    entry = f"{target_ip} {domain} auth.{domain} harbor.{domain} {HOSTS_MARKER}\n"
    lines = [
        line for line in hosts_path.read_text(encoding="utf-8").splitlines(keepends=True)
        if HOSTS_MARKER not in line and f" {domain}" not in line
    ]
    lines.append(entry)
    run(["sudo", "tee", "/etc/hosts"], input_text="".join(lines))


def update_minikube_etc_hosts(target_ip: str, domain: str) -> None:
    """Idempotently map `domain` and its subdomains inside the Minikube node's `/etc/hosts`."""
    remote_cmd = (
        f"sudo sed -i '/{HOSTS_MARKER}/d' /etc/hosts && "
        f"echo '{target_ip} {domain} auth.{domain} harbor.{domain} {HOSTS_MARKER}' | sudo tee -a /etc/hosts >/dev/null"
    )
    run(["minikube", "ssh", remote_cmd])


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
    args = parser.parse_args()

    config_path = Path(args.config).resolve()
    cfg = load_config(config_path)
    domain = (cfg.get("public_domain") or "").strip()
    if not domain:
        print("Error: `public_domain` is empty in configuration file.", file=sys.stderr)
        sys.exit(1)

    is_minikube = detect_minikube(args.mode, cfg)
    cluster_ip = get_cluster_ip(cfg, is_minikube)

    ca_crt, _, _, _ = ensure_pki(domain, force_renew=args.force_renew)
    sync_root_crt_to_config(config_path, ca_crt)
    install_host_trust_store(ca_crt)
    update_host_etc_hosts(cluster_ip, domain)
    if is_minikube:
        update_minikube_etc_hosts(cluster_ip, domain)

    print(f"[OK] Prepared private PKI for '{domain}' ({cluster_ip}) in {CERTS_DIR}")
    print(f"[OK] Synced root_crt_pem into {config_path}")


if __name__ == "__main__":
    main()