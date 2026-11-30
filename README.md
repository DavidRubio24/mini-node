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

## Prerequisites

### System Requirements

- **Operating System**: Linux (Ubuntu/Debian recommended)
- **Kubernetes**: Minikube or production Kubernetes cluster

### Required Software

The following tools must be installed before running the installation:

1. **Python 3** with dependencies
   ```bash
   sudo apt-get update
   sudo apt-get -y install python3 python3-pip python3-yaml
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
  git clone https://github.com/EUCAIM/dataset-explorer.git
  cd ..
  ```


### Required Configuration Files

1. **config.private.yaml** - Main configuration file
   - Template: `config.yaml`
   - Contains: domain, passwords, database settings, OIDC configuration, etc.
   
   The first time you must create your own private copy from the template  
   and adjust the values in your copy according to your deployment case using your favorite editor, mke sure to update at least:
   - `host_path`: must match the host directory mounted into Minikube (e.g., `/home/ubuntu/<host-data-path>/`).
   - `public_domain`: your node's domain (or `"localhost"` for local/tunneled access).
   - `oidc`: replace all `[]` placeholders in `authorization_endpoint`, `jwks_endpoint`, `issuer`, and `redirect_uri` with your `public_domain`.
   ```
   cp config.yaml config.private.yaml
   nano config.private.yaml
   ```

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

2. **eucaim-node-realm.private.json** - Keycloak realm configuration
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
   - Ensure all required repositories has been downloaded *(see [Required Repositories](#required-repositories) above)*.
   - Prepare your private copy of the configuration file *(see [Required Configuration Files](#required-configuration-files) above)*.

2. **Start Minikube** with the host data folder mounted
   ```bash
   minikube start --mount --mount-string="/home/ubuntu/<host-data-path>:/var/hostpath-provisioner"
   ```
3. **Find the best flavour for your installation**
   - local: Keycloack, Dataset-service, Orthanc, Postgres, Dsws, Kubeapps, Guacamole and Jobman-services.
   - federated: local + Federated-search and FTS.
   - t2-install: Keycloack, Dataset-service, Postgres and FTS.
   - t3-install: Keycloack, Dataset-service, Posgres, Dsws, Jobman-service and FTS.
5. **Run the installation**
   ```bash
   python3 install.py <flavor>              # flavor: local | federated | t2-install | t3-install
   # or explicitly:
   python3 install.py <flavor> --release minikube
   ```

---

### Option B — Production Kubernetes cluster

1. **Prepare the environment**
   - Ensure all required software has been installed *(see [Required Software](#required-software) above)*.
     Ensure `kubectl` is configured for the target cluster: `kubectl cluster-info`
   - Ensure all required repositories has been downloaded *(see [Required Repositories](#required-repositories) above)*.
   - Prepare your private copy of the configuration file *(see [Required Configuration Files](#required-configuration-files) above)*.
   
2. **Run the installation**
   ```bash
   python3 install.py <flavor> --k8s
   ```

   > **Manual steps for production clusters:**
   > - **OIDC kube-apiserver**: Configure OIDC flags on the API server (see installer output for details)
   > - **Orthanc wrapper**: The installer extracts files and runs `npm install` locally
   >   using `{host_path}/orthanc/orthanc-wrapper/`. Ensure `npm` is available on the machine.
   > - **Bindfs mounts**: Set up manually on cluster nodes if datalake symlink resolution is needed
   > - **Ingress**: Ensure an ingress controller (nginx) is installed in the cluster



## Security Notes

 **Never commit these files to public repositories:**
- `config.private.yaml`
- `eucaim-node-realm.private.json`
- Any files ending in `.private.*`
- Password files like `guacamole-eucaim-user-creator-password.txt`
