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

For deployments using private/internal domains (such as `mininode.internal`) where Let's Encrypt cannot issue public certificates, pass `--private-tls` to `install.py` (implemented in `private_tls.py`) to automate local Root CA creation, wildcard certificate generation, DNS resolution, and cluster-wide CA trust store injection.

## Prerequisites

### System Requirements

- **Operating System**: Linux (Ubuntu/Debian recommended)
- **Kubernetes**: Minikube or production Kubernetes cluster

### Required Software

The following tools must be installed before running the installation:

1. **Python 3** with dependencies
   ```bash
   sudo apt-get update
   sudo apt-get -y install python3 python3-pip python3-yaml python3-requests openssl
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
   - Service credentials: replace placeholder passwords in `postgres`, `keycloak`, `guacamole.adminPassword`, `guacamole.user_creator_password`, and `orthanc`.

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

3. **Find the best flavour for your installation**
   - `local`: Keycloak, Dataset-service, Orthanc, Postgres, Dsws, Kubeapps, Guacamole and Jobman-services.
   - `federated`: `local` + Federated-search and FTS.
   - `t2-install`: Keycloak, Dataset-service, Postgres and FTS.
   - `t3-install`: Keycloak, Dataset-service, Postgres, Dsws, Jobman-service and FTS.

4. **Run the installation**
   - Public domain (Let's Encrypt):
     ```bash
     python3 install.py <flavor>              # flavor: local | federated | t2-install | t3-install
     ```
   - Private / internal domain (such as `mininode.internal`):
     ```bash
     python3 install.py <flavor> --private-tls
     ```
   - See [Private / Internal Domain TLS Setup](#private--internal-domain-tls-setup) below for details, standalone CA re-application/renewal (`--private-tls-only`), and browser Root CA import instructions.

---

### Option B — Production Kubernetes cluster

> `--k8s` deploys onto an **already-running** Kubernetes cluster (it does not install Kubernetes itself). `kubectl cluster-info` must already succeed before running `install.py --k8s`.

1. **Prepare the environment**
   - Ensure all required software has been installed *(see [Required Software](#required-software) above)*, including `npm` (used for the Orthanc wrapper) and an NGINX Ingress Controller installed in the cluster.
   - Ensure `kubectl` is configured and connected to your target cluster: `kubectl cluster-info`
   - *Example single-node k3s setup (if starting on a fresh Ubuntu machine without a cluster yet):*
     ```bash
     curl -sfL https://get.k3s.io | INSTALL_K3S_EXEC="--disable=traefik" sh -
     mkdir -p ~/.kube
     sudo cp /etc/rancher/k3s/k3s.yaml ~/.kube/config
     sudo chown $(id -u):$(id -g) ~/.kube/config
     helm repo add ingress-nginx https://kubernetes.github.io/ingress-nginx
     helm repo update
     helm upgrade --install ingress-nginx ingress-nginx/ingress-nginx --namespace ingress-nginx --create-namespace
     ```
   - Ensure all required repositories have been downloaded *(see [Required Repositories](#required-repositories) above)*.
   - Prepare your private copy of the configuration file *(see [Required Configuration Files](#required-configuration-files) above)*:
     - `kubeapiserver_ip`: replace the Minikube default (`192.168.49.2:8443`) with your Kubernetes API server endpoint.
     - `nfs_server` / `nfs_share`: set these if backing `host_path` (e.g., `/pv`) with NFS; if deploying without NFS set `nfs_server: ""` or `install.py` will try to mount `/pv`.
     - `host_path`: ensure the configured local directory exists on the node when not using NFS (e.g., `mkdir -p /home/ubuntu/k3s-data` with `host_path: "/home/ubuntu/k3s-data/"`).

2. **Run the installation**
   - Public domain (Let's Encrypt):
     ```bash
     python3 install.py <flavor> --k8s
     ```
   - Private / internal domain:
     ```bash
     python3 install.py <flavor> --k8s --private-tls
     ```

3. **Complete manual cluster steps (once per cluster)**
   `install.py --k8s` prints these remaining steps at the end of the installation output:

   - **OIDC on `kube-apiserver` (required for Kubeapps login)**
     *(Dataset Explorer, Keycloak, Orthanc, and Guacamole work without this step, and it only needs to be done once per cluster.)*
     Configure your API server with these OIDC flags (replace `<public_domain>` with your `public_domain`, and include `--oidc-ca-file` when using `--private-tls`):
     - `--oidc-issuer-url=https://<public_domain>/auth/realms/EUCAIM-NODE`
     - `--oidc-client-id=kubernetes`
     - `--oidc-username-claim=preferred_username`
     - `--oidc-username-prefix=oidc:`
     - `--oidc-groups-claim=groups`
     - `--oidc-groups-prefix=oidc:`
     - *(Private TLS only)* `--oidc-ca-file=/etc/rancher/k3s/oidc-ca.crt` (or `/etc/kubernetes/pki/oidc-ca.crt` on `kubeadm`) after copying `certs.private/ca.crt` to the control-plane node(s).

     How to apply by distribution:
     - **k3s**: Copy `certs.private/ca.crt` to `/etc/rancher/k3s/oidc-ca.crt` (if using `--private-tls`), add `kube-apiserver-arg:` entries in `/etc/rancher/k3s/config.yaml`, and restart k3s:
       ```yaml
       # /etc/rancher/k3s/config.yaml
       kube-apiserver-arg:
         - "oidc-issuer-url=https://<public_domain>/auth/realms/EUCAIM-NODE"
         - "oidc-client-id=kubernetes"
         - "oidc-ca-file=/etc/rancher/k3s/oidc-ca.crt"
         - "oidc-username-claim=preferred_username"
         - "oidc-username-prefix=oidc:"
         - "oidc-groups-claim=groups"
         - "oidc-groups-prefix=oidc:"
       ```
       ```bash
       sudo systemctl restart k3s
       ```
     - **kubeadm**: Add those `--oidc-*` flags to `/etc/kubernetes/manifests/kube-apiserver.yaml`.
     - **Managed Kubernetes**: Configure OIDC via your cloud provider's cluster settings.

   - **`bindfs` mounts on cluster nodes (for desktop/jobman datalake and dataset access)**
     *(Needed on each node running user desktops or `jobman` workloads so Orthanc symlinks resolve read-only.)*
     ```bash
     sudo apt-get install -y bindfs
     sudo mkdir -p /var/lib/orthanc /mnt/datalake /mnt/datasets
     sudo bindfs <host_path>/orthanc/orthanc-storage /var/lib/orthanc -o nouser,ro,resolve-symlinks,perms=o+rD
     sudo bindfs <host_path>/orthanc/orthanc-storage/storage_link /mnt/datalake -o ro,resolve-symlinks,perms=o+rD,dev,suid
     sudo bindfs <host_path>/dataset-service/datasets /mnt/datasets -o nouser,ro,resolve-symlinks,perms=o+rD
     ```
     Persist these mounts in `/etc/fstab` if you want them to survive node reboots.


## Private / Internal Domain TLS Setup

When deploying on a private or air-gapped domain (such as `mininode.internal`) where Let's Encrypt cannot issue public certificates, pass `--private-tls` to `install.py` to generate a local Root CA (`certs.private/ca.crt`) and wildcard TLS certificate and automatically configure cluster-wide DNS and CA trust (see [private_tls.py](private_tls.py) for implementation details).

To re-apply TLS configuration or rotate the Root CA on an existing deployment without reinstalling services:
```bash
python3 install.py --private-tls-only
# or regenerate certs.private/ca.crt and roll out the new CA across workloads:
python3 install.py --private-tls-only --force-renew-tls
```
Add `--k8s` when targeting a production Kubernetes cluster instead of Minikube.

### Client Browser Setup (Private CA)

To access `https://<public_domain>` from your browser without TLS warnings, import `certs.private/ca.crt` as a trusted Certificate Authority:
- **Chrome / Chromium**: Open *Settings → Privacy and security → Security → Manage certificates → Authorities → Import*, select `certs.private/ca.crt`, and enable **Trust this certificate for identifying websites**.
- **Firefox**: Open *Settings → Privacy & Security → Certificates → View Certificates → Authorities → Import*, select `certs.private/ca.crt`, and enable **Trust this CA to identify websites**.
- **Microsoft Edge**:
  - *Windows / macOS*: Import `certs.private/ca.crt` into the OS trusted root store (Windows: double-click `ca.crt` → *Install Certificate → Local Machine / Current User → Trusted Root Certification Authorities*; macOS: import into Keychain Access as described under Safari).
  - *Linux*: Open *Settings → Privacy, search, and services → Security → Manage certificates → Authorities → Import*, select `certs.private/ca.crt`, and enable **Trust this certificate for identifying websites**.
- **Opera**: Open *Settings → Privacy & security → Security → Manage certificates* (or on Windows/macOS install into the OS trusted root store via the button there), select **Authorities → Import**, choose `certs.private/ca.crt`, and enable **Trust this certificate for identifying websites**.
- **Safari (macOS)**: Double-click `certs.private/ca.crt` (or open *Keychain Access*, select the **login** or **System** keychain, and drag `certs.private/ca.crt` in), double-click the imported certificate, expand **Trust**, and set **When using this certificate** to **Always Trust**.


## Security Notes

 **Never commit these files to public repositories:**
- `config.private.yaml`
- `eucaim-node-realm.private.json`
- `certs.private/` (`ca.key`, `tls.key`, and generated private certificates)
- Any files ending in `.private.*`
- Password files like `guacamole-eucaim-user-creator-password.txt`
