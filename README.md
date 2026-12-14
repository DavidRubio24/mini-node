# EUCAIM Node Installation

This repository contains the installation and configuration scripts for deploying a complete EUCAIM node infrastructure on Kubernetes.

## Overview

The installation script (`install.py`) automates the deployment of:
- Keycloak (authentication/authorization)
- Dataset Service (core data management)
- Dataset Explorer (web frontend)
- Guacamole (remote desktop gateway)
- Harbor (container registry)
- Kubeapps (application management)
- Kubernetes Dashboard
- DSWS Operator (workspace management)
- cert-manager (SSL certificate management)

For deployments using private/internal domains (such as `mininode.internal`) where Let's Encrypt cannot issue public certificates, companion scripts (`pre_install_tls.py` and `post_install_tls.py`) automate local Root CA creation, wildcard certificate generation, DNS resolution, and cluster-wide CA trust store injection.

## Prerequisites

### System Requirements

- **Operating System**: Linux (Ubuntu/Debian recommended)
- **Kubernetes**: Minikube or production Kubernetes cluster

### Required Software

The following tools must be installed before running the installation:

1. **Python 3** with dependencies
   ```bash
   sudo apt-get update
   sudo apt-get -y install python3 python3-pip python3-yaml openssl
   ```

2. **Git** (version control)
   ```bash
   sudo apt-get install git
   ```

3. **Docker** (container runtime)
   ```bash
   curl -fsSL https://get.docker.com -o get-docker.sh
   sudo sh get-docker.sh
   sudo usermod -aG docker $USER
   newgrp docker   # or log out and back in for group changes to take effect
   ```

4. **Minikube** *(only for development/single-node setup — skip if using a production Kubernetes cluster)*
   ```bash
   curl -LO https://storage.googleapis.com/minikube/releases/latest/minikube-linux-amd64
   sudo install minikube-linux-amd64 /usr/local/bin/minikube
   ```

5. For production Kubernetes, ensure **`kubectl`** is installed and your kubeconfig is configured to point to the target cluster:
   ```bash
   # Example: install kubectl
   curl -LO "https://dl.k8s.io/release/$(curl -sL https://dl.k8s.io/release/stable.txt)/bin/linux/amd64/kubectl"
   sudo install kubectl /usr/local/bin/kubectl
   # Verify cluster access
   kubectl cluster-info
   ```

6. **Helm** (Kubernetes package manager)
   ```bash
   curl https://raw.githubusercontent.com/helm/helm/main/scripts/get-helm-3 | bash
   ```

7. **Node.js / npm** *(required for Jobman build steps and the Orthanc wrapper on production clusters)*
   ```bash
   sudo apt-get install nodejs npm
   ```
   > Required before installing Jobman, because the installer builds/installs the Jobman frontend assets with Node.js/npm.

### Required Repositories

Some repositories must be cloned manually before running the installation:

- **This one**
   ```bash
   git clone https://github.com/EUCAIM/mini-node.git
   cd mini-node
   ```

- **k8s-deploy-node** — Kubernetes manifests and bundled Jobman deployment assets for this integration branch
  ```bash
  git clone --branch 11-integrate-jobman-mini-node https://github.com/EUCAIM/k8s-deploy-node.git
  ```
  This branch already includes the `jobman-service/` manifests and related Jobman assets, so no separate `EUCAIM/jobman` clone is required.

- **dataset-explorer** — web frontend *(cloned inside k8s-deploy-node)*
  ```bash
  cd k8s-deploy-node
  git clone --branch v3.4.0 https://github.com/EUCAIM/dataset-explorer.git
  cd ..

  ```


### Required Configuration Files

1. **config.private.yaml** - Main configuration file
   - Template: `config.yaml`
   - Contains: domain, passwords, database settings, OIDC configuration, etc.
   The first time you must create your own private copy from the template and adjust the values in your copy according to your deployment case.
   ```bash
   cp config.yaml config.private.yaml
   nano config.private.yaml
   ```
  After that, you must update at least:
   - `host_path`: must match the host directory mounted into Minikube (see Option A 2nd instruction).
   - `public_domain`: your node's domain (or `"localhost"` for local/tunneled access).
   - `oidc`: replace all `[]` placeholders in `authorization_endpoint`, `jwks_endpoint`, `issuer`, and `redirect_uri` with your `public_domain`.

   Optional field for user-management jobs talking to kube-apiserver:
   ```yaml
   kubeapiserver_ip: "kubeserver.localdomain:6443"
   ```
   Notes:
   - Use `IP:PORT` format.
   - Default if empty in minikube mode: `kubeserver.localdomain:8443`.
   - Default if empty in `--k8s` mode: `kubeserver.localdomain:6443`.

   Optional fields for NFS host path mounting in `--k8s` mode:
   ```yaml
   nfs_server: "kubeserver.localdomain"
   nfs_share: "/pv"
   ```
   Notes:
   - Prefer a private/internal IP in `nfs_server`.
   - If `nfs_server` is empty, installer tries `managed-nfs-storage` StorageClass parameters.

1. **eucaim-node-realm.private.json** - Keycloak realm configuration
   - Template: `eucaim-node-realm.json`
   - Contains: client secrets, realm settings, identity providers
   
   You don't need to create this one, it is automatically created by the script the first time with random client secrets
   and later, when upgrading, it will be read to keep the same secrets.


## Installation Steps

The script supports the deployment on Kubernetes, selected via the `--k8s` flag:

| Flag | Target | kubectl command used |
|---|---|---|
| `--k8s` | Production Kubernetes cluster | `kubectl` |


---

### Option A — Minikube (development / single-node)

1. **Prepare the environment**
   - Ensure all required software has been installed *(see [Required Software](#required-software) above)*.
   - Ensure all required repositories have been downloaded *(see [Required Repositories](#required-repositories) above)*.
   - Prepare your private copy of the configuration file *(see [Required Configuration Files](#required-configuration-files) above)*.

2. **Start Minikube** with the host data folder mounted
   Create the directory configured as `host_path` in `config.private.yaml` (e.g., `/home/ubuntu/minikube-data`) and substitute that exact path in `--mount-string`:
   ```bash
   mkdir -p /home/ubuntu/minikube-data
   minikube start --mount --mount-string="/home/ubuntu/minikube-data:/var/hostpath-provisioner"
   ```

3. *(Optional — Private / Internal Domains Only)* **Generate local PKI and DNS entries**
   - Skip this step if `public_domain` is a publicly resolvable domain using Let's Encrypt.
   - If `public_domain` is an internal domain (e.g., `mininode.internal`), run `pre_install_tls.py` before `install.py` to generate a local Root CA (`certs.private/ca.crt`), a wildcard leaf certificate (`*.<public_domain>`), trust the CA on the host, and configure `/etc/hosts` on both the host and Minikube VM:
   ```bash
   python3 pre_install_tls.py --config config.private.yaml --mode minikube
   ```

4. **Find the best flavour for your installation**
   - `local`: Keycloak, Dataset-service, Orthanc, Postgres, Dsws, Kubeapps, Guacamole and Jobman-services.
   - `federated`: `local` + Federated-search and FTS.
   - `t2-install`: Keycloak, Dataset-service, Postgres and FTS.
   - `t3-install`: Keycloak, Dataset-service, Postgres, Dsws, Jobman-service and FTS.

5. **Run the installation**
   ```bash
   python3 install.py <flavor>              # flavor: local | federated | t2-install | t3-install
   # or explicitly:
   python3 install.py <flavor> --release minikube
   ```

6. *(Optional — Private / Internal Domains Only)* **Configure cluster OIDC CA trust, Ingress TLS, and workload trust stores**
   - If using a private/internal domain, run `post_install_tls.py` after `install.py` completes (and re-run it whenever you regenerate the CA with `pre_install_tls.py --force-renew` so workloads and `kube-apiserver` roll over to the new CA):
   ```bash
   python3 post_install_tls.py --config config.private.yaml --mode minikube
   ```
   - See [Private / Internal Domain TLS Setup](#private--internal-domain-tls-setup) below for details and browser Root CA import instructions.

---

### Option B — Production Kubernetes cluster

1. **Prepare the environment**
   - Ensure all required software has been installed *(see [Required Software](#required-software) above)*.
     Ensure `kubectl` is configured for the target cluster: `kubectl cluster-info`
   - Ensure all required repositories have been downloaded *(see [Required Repositories](#required-repositories) above)*.
   - Prepare your private copy of the configuration file *(see [Required Configuration Files](#required-configuration-files) above)*.
   - *(Optional — Private / Internal Domains Only)* If `public_domain` is not publicly resolvable, run `python3 pre_install_tls.py --config config.private.yaml --mode k8s` first.
   
2. **Run the installation**
   ```bash
   python3 install.py <flavor> --k8s
   ```

3. *(Optional — Private / Internal Domains Only)* **Configure Ingress TLS and workload trust stores**
   ```bash
   python3 post_install_tls.py --config config.private.yaml --mode k8s
   ```

   > **Manual steps for production clusters:**
   > - **OIDC kube-apiserver**: Configure OIDC flags on the API server (see installer output for details; if using a private CA, also pass `--oidc-ca-file=/etc/kubernetes/pki/oidc-ca.crt`)
   > - **Orthanc wrapper**: The installer extracts files and runs `npm install` locally
   >   using `{host_path}/orthanc/orthanc-wrapper/`. Ensure `npm` is available on the machine.
   > - **Bindfs mounts**: Set up manually on cluster nodes if datalake symlink resolution is needed
   > - **Ingress**: Ensure an ingress controller (nginx) is installed in the cluster


## Private / Internal Domain TLS Setup

By default, `install.py` relies on `cert-manager` and Let's Encrypt (`letsencrypt-prod`), which requires `public_domain` to be reachable from the public internet on ports `80` and `443`. When deploying on a private or air-gapped domain (such as `mininode.internal`), `pre_install_tls.py` and `post_install_tls.py` automate end-to-end TLS trust without modifying `install.py`:

- **`pre_install_tls.py`** (run before `install.py`):
  - Generates a persistent 10-year Root CA (`certs.private/ca.crt`, `certs.private/ca.key`) with `basicConstraints=CA:TRUE` and `keyUsage=keyCertSign,cRLSign` (required by Python 3.13+ strict X.509 verification in services like `orthanc-auth-service`), plus a wildcard leaf certificate (`certs.private/tls.crt`, `certs.private/tls.key`) with SANs for `<public_domain>` and `*.<public_domain>`.
  - Installs the Root CA into `/usr/local/share/ca-certificates/` on the host and adds `<public_domain>`, `auth.<public_domain>`, and `harbor.<public_domain>` to `/etc/hosts` on the host and Minikube VM (rewriting `/etc/hosts` in place inside Minikube to avoid `sed -i` device-busy errors).
- **`post_install_tls.py`** (run after `install.py`):
  - Copies `ca.crt` into Minikube and configures `--oidc-ca-file=/var/lib/minikube/certs/oidc-ca.crt` (or `AuthenticationConfiguration` `certificateAuthority` when `--authentication-config` is used) on `kube-apiserver` so Kubernetes validates Keycloak OIDC tokens (required by Kubeapps).
  - Consolidates CoreDNS `hosts` entries into a single `hosts` block so in-cluster pods resolve `<public_domain>` and its subdomains directly to the Ingress IP while preserving existing entries such as `host.minikube.internal`.
  - Strips `cert-manager.io/cluster-issuer` annotations, removes stale cert-manager `Certificate`/`Order` objects for those secrets, and populates all Ingress TLS secrets across namespaces with the local wildcard certificate.
  - Mounts the `mininode-ca` ConfigMap and sets `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, and `NODE_EXTRA_CA_CERTS` on `kubeapps` (including `kubeapps-internal-kubeappsapis` and `kubeapps-internal-apprepository-controller`), `dataset-service`, `orthanc` (including `orthanc-auth-service` and `orthanc-wrapper`), `dsws-operator`, `jobman-service`, and `fem-client` (when deployed), using a CA SHA-256 annotation to trigger rolling restarts whenever the CA changes.
  - Patches Kubeapps `AppRepository` (`spec.syncJobPodTemplate`) and its asset-sync `CronJob` so chart repository synchronization trusts the private CA across controller reconciliations.
  - Injects an `initContainer` into `guacamole-guacamole` (skipping `guacd`) to import `ca.crt` into Java's `cacerts` truststore via `keytool` and mounts it at both Java 8 (`jre/lib/security/cacerts`) and Java 11+ (`lib/security/cacerts`) paths.
  - Waits for `dataset-service-backend` to roll out, then patches `/var/on-event-jobs/*.yaml` job templates on the `dataset-service` PVC so asynchronous user-provisioning jobs trust Keycloak when configuring API tokens.

### Client Browser Setup (Private CA)

To access `https://<public_domain>` from your browser without TLS warnings, import `certs.private/ca.crt` into your browser's **Authorities** certificate store:
- **Chrome / Chromium**: Open *Settings → Privacy and security → Security → Manage certificates → Authorities → Import*, select `certs.private/ca.crt`, and enable **Trust this certificate for identifying websites**.
- **Firefox**: Open *Settings → Privacy & Security → Certificates → View Certificates → Authorities → Import*, select `certs.private/ca.crt`, and enable **Trust this CA to identify websites**.


## Security Notes

 **Never commit these files to public repositories:**
- `config.private.yaml`
- `eucaim-node-realm.private.json`
- `certs.private/` (`ca.key`, `tls.key`, and generated private certificates)
- Any files ending in `.private.*`
- Password files like `guacamole-eucaim-user-creator-password.txt`
