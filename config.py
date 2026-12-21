import os
import yaml


class Config:
    def __init__(self, cfg: dict):
        # Top-level required keys
        required_top = ['host_path', 'public_domain', 'postgres', 'keycloak', 'oidc']
        for key in required_top:
            if key not in cfg:
                raise ValueError(f"Missing required top-level config key: '{key}'")

        # Resolve host_path: replace /home/ubuntu with actual home dir if needed
        raw_host_path = cfg['host_path']
        actual_home = os.path.expanduser('~')
        if '/home/ubuntu' in raw_host_path and actual_home != '/home/ubuntu':
            resolved = raw_host_path.replace('/home/ubuntu', actual_home)
            print(f"Warning: host_path in config points to /home/ubuntu but running as {os.environ.get('USER','?')}. "
                  f"Auto-correcting to: {resolved}")
            raw_host_path = resolved
        self.host_path = raw_host_path

        self.public_domain = cfg['public_domain']
        # Optional; explicit Kubernetes API server endpoint  "IP:PORT"
        self.kubeapiserver_ip = cfg.get('kubeapiserver_ip', '')
        # Optional; NFS endpoint used when host_path depends on an external NFS mount.
        # Example: nfs_server="192.168.1.241", nfs_share="/pv"
        self.nfs_server = cfg.get('nfs_server', 'kubeserver.localdomain')
        self.nfs_share = cfg.get('nfs_share', '/pv')

        # Optional: Use Gateway API instead of traditional Ingress (default: False for backward compatibility)
        self.use_gateway_api = cfg.get('use_gateway_api', False)

        # COMMENTED: Optional storage provisioning method selection
        # self.use_storageclass_pvcs = cfg.get('use_storageclass_pvcs', False)
        # When True: uses StorageClass (0-pvcs-storageclass.yaml) for dynamic provisioning
        # When False: uses manual PVs with hostPath (0-pvcs.yaml) with specific directory paths

        # Subsections
        self.postgres = Config.Postgres(cfg['postgres'])
        self.keycloak = Config.Keycloak(cfg['keycloak'])
        self.oidc = Config.OIDC(cfg['oidc'])

        # Optional: Platform admin user (simple fields, not a class)
        if 'platform_admin_user' in cfg:
            pa = cfg['platform_admin_user']
            if pa.get('password', 'supersecret_platform_admin') == 'supersecret_platform_admin':
                pass   # the default password is not acceptable
            else:
                self.platform_admin_username = pa.get('username')
                self.platform_admin_email = pa.get('email')
                self.platform_admin_password = pa.get('password')

        # Optional: Let's Encrypt configuration for TLS certificates
        if 'letsencrypt' in cfg:
            self.letsencrypt = Config.LetsEncrypt(cfg['letsencrypt'])

        # Optional: Private / existing CA and custom ACME server configuration
        if cfg.get('private_tls'):
            self.private_tls = Config.PrivateTLS(cfg['private_tls'])
        else:
            self.private_tls = None

        # Optional: Tracer service configuration
        if 'tracer' in cfg:
            self.tracer = Config.Tracer(cfg['tracer'])

        # Optional: Focus + Beam proxy configuration
        if 'focus' in cfg:
            self.focus = Config.Focus(cfg['focus'])

        # Optional: Orthanc configuration
        if 'orthanc' in cfg:
            self.orthanc = Config.Orthanc(cfg['orthanc'])

        # Optional: Guacamole PostgreSQL configuration
        if 'guacamole' in cfg:
            self.guacamole = Config.Guacamole(cfg['guacamole'])

        # Optional: Jobman configuration
        if 'jobman' in cfg:
            self.jobman = Config.Jobman(cfg['jobman'])

    class Postgres:
        def __init__(self, pg: dict):
            required = ['db_password', 'username', 'database']
            for key in required:
                if key not in pg:
                    raise ValueError(f"Missing required postgres config key: '{key}'")
            self.db_password = pg['db_password']
            self.username = pg['username']
            self.database = pg['database']
            # Optional: host and port can default
            self.db_host = pg.get('db_host')
            self.db_port = pg.get('db_port')

    class Keycloak:
        def __init__(self, kc: dict):
            required = ['admin_username', 'admin_password', 'db_password', 'admin_emails']
            for key in required:
                if key not in kc:
                    raise ValueError(f"Missing required keycloak config key: '{key}'")
            self.admin_username = kc['admin_username']
            self.admin_password = kc['admin_password']
            self.db_password = kc['db_password']
            self.admin_emails = kc['admin_emails']
            self.http_relative_path = kc.get('http_relative_path', '/')

            # Optional: client_secret for dataset-service authentication
            self.client_secret = kc.get('client_secret', '')

            # IDP LSRI configuration (optional)
            if 'idp_lsri' in kc:
                self.idp_lsri = Config.Keycloak.Idp_lsri(kc['idp_lsri'])
            else:
                # Create default idp_lsri with disabled configuration
                self.idp_lsri = Config.Keycloak.Idp_lsri({
                    'enabled': 'false',
                    'client_id': '',
                    'client_secret': ''
                })

        class Idp_lsri:
            def __init__(self, idp: dict):
                # All fields are optional with defaults
                self.enabled = idp.get('enabled', 'false')
                self.client_id = idp.get('client_id', '')
                self.client_secret = idp.get('client_secret', '')

    class OIDC:
        def __init__(self, od: dict):
            required = [
                'authorization_endpoint', 'jwks_endpoint', 'issuer',
                'clientID', 'redirect_uri', 'username_claim_type', 'groups_claim_type'
            ]
            for key in required:
                if key not in od:
                    raise ValueError(f"Missing required OIDC config key: '{key}'")
            self.authorization_endpoint = od['authorization_endpoint']
            self.jwks_endpoint = od['jwks_endpoint']
            self.issuer = od['issuer']
            self.client_id = od['clientID']
            self.redirect_uri = od['redirect_uri']
            self.username_claim_type = od['username_claim_type']
            self.groups_claim_type = od['groups_claim_type']

    class LetsEncrypt:
        def __init__(self, le: dict):
            required = ['email']
            for key in required:
                if key not in le:
                    raise ValueError(f"Missing required letsencrypt config key: '{key}'")
            self.email = le['email']
            # Optional: use staging environment for testing
            self.use_staging = le.get('use_staging', False)

    class PrivateTLS:
        def __init__(self, pt: dict):
            if not isinstance(pt, dict):
                raise ValueError("Config key 'private_tls' must be a mapping")

            def _str(mapping: dict, key: str) -> str:
                val = mapping.get(key)
                return "" if val is None else str(val).strip()

            self.ca_cert_path = _str(pt, 'ca_cert_path')
            self.ca_key_path = _str(pt, 'ca_key_path')
            self.tls_cert_path = _str(pt, 'tls_cert_path')
            self.tls_key_path = _str(pt, 'tls_key_path')
            self.manage_dns = bool(pt.get('manage_dns', True))

            raw_acme = pt.get('acme')
            if raw_acme is not None and raw_acme != {}:
                if not isinstance(raw_acme, dict):
                    raise ValueError("Config key 'private_tls.acme' must be a mapping")
                self.acme = Config.PrivateTLS.ACME(raw_acme)
            else:
                self.acme = None

            if bool(self.tls_cert_path) != bool(self.tls_key_path):
                raise ValueError(
                    "Both 'private_tls.tls_cert_path' and 'private_tls.tls_key_path' must be set together"
                )
            if self.ca_key_path and not self.ca_cert_path:
                raise ValueError(
                    "'private_tls.ca_key_path' requires 'private_tls.ca_cert_path'"
                )

            acme_enabled = self.acme_enabled
            if acme_enabled and self.tls_cert_path:
                raise ValueError(
                    "'private_tls.tls_cert_path' cannot be combined with 'private_tls.acme'"
                )
            if acme_enabled and not self.ca_cert_path and not self.acme.use_system_ca:
                raise ValueError(
                    "'private_tls.acme' requires 'private_tls.ca_cert_path' "
                    "(or set 'private_tls.acme.use_system_ca: true')"
                )
            if (
                self.ca_cert_path
                and not acme_enabled
                and not self.tls_cert_path
                and not self.ca_key_path
            ):
                raise ValueError(
                    "'private_tls.ca_cert_path' requires one of: 'private_tls.acme', "
                    "'private_tls.tls_cert_path' + 'private_tls.tls_key_path', or 'private_tls.ca_key_path'"
                )

        @property
        def acme_enabled(self) -> bool:
            return bool(self.acme and self.acme.enabled)

        class ACME:
            def __init__(self, acme: dict):
                def _str(key: str) -> str:
                    val = acme.get(key)
                    return "" if val is None else str(val).strip()

                self.server = _str('server')
                self.email = _str('email')
                self.issuer_name = _str('issuer_name')
                self.ingress_class = _str('ingress_class')
                self.ca_bundle_path = _str('ca_bundle_path')
                self.use_system_ca = bool(acme.get('use_system_ca', False))
                self.skip_tls_verify = bool(acme.get('skip_tls_verify', False))
                self.eab_key_id = _str('eab_key_id')
                self.eab_hmac_key = _str('eab_hmac_key')
                self.eab_key_algorithm = _str('eab_key_algorithm')

                if self.skip_tls_verify and (self.ca_bundle_path or self.use_system_ca):
                    raise ValueError(
                        "'private_tls.acme.skip_tls_verify' cannot be combined with "
                        "'ca_bundle_path' or 'use_system_ca'"
                    )
                if self.ca_bundle_path and self.use_system_ca:
                    raise ValueError(
                        "'private_tls.acme.ca_bundle_path' cannot be combined with 'use_system_ca'"
                    )
                if bool(self.eab_key_id) != bool(self.eab_hmac_key):
                    raise ValueError(
                        "Both 'private_tls.acme.eab_key_id' and 'private_tls.acme.eab_hmac_key' "
                        "must be set together"
                    )
                if self.eab_key_algorithm and not self.eab_key_id:
                    raise ValueError(
                        "'private_tls.acme.eab_key_algorithm' requires 'eab_key_id' and 'eab_hmac_key'"
                    )

            @property
            def enabled(self) -> bool:
                return bool(self.server or self.issuer_name)

            @property
            def effective_issuer_name(self) -> str:
                return self.issuer_name or ("mininode-acme" if self.server else "")

    class Tracer:
        def __init__(self, tr: dict):
            self.url = tr.get('url', '')  # URL is optional

    class Orthanc:
        def __init__(self, oc: dict):
            self.patient_id_encryption_key = oc.get('patient_id_encryption_key', '')
            self.admin_username            = oc.get('admin_username', 'admin')
            self.admin_password            = oc.get('admin_password', 'admon')
            self.db_orthanc_password       = oc.get('db_orthanc_password')
            self.db_keycloak_password      = oc.get('db_keycloak_password')
            self.auth_secret_key           = oc.get('auth_secret_key')
            self.kc_admin_user             = oc.get('kc_admin_user', 'admin')
            self.kc_admin_password         = oc.get('kc_admin_password')
            self.svc_internal_user         = oc.get('svc_internal_user', 'svc-internal')
            self.svc_internal_password     = oc.get('svc_internal_password')
            self.node_name                 = oc.get('node_name', 'orthanc-node')

    class Focus:
        def __init__(self, fc: dict):
            # Files bundled with the installer (repo root) unless overridden.
            _certs_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "certs", "fed-search")
            self.provider = fc['provider']
            self.focus_api_key = fc.get('focus_api_key', '')
            self.dataset_service_auth_header = fc.get('dataset_service_auth_header', '')
            # Shared token used for dataset-service API auth from fed-search. Stored in
            # the dataset-service DATASET_SERVICE_CONFIG (self.eucaim_search_token) and
            # sent by focus as the header 'Secret <token>' via the api-keys secret.
            self.eucaim_search_token = fc.get('eucaim_search_token', '')
            self.beam_broker_url = fc.get('beam_broker_url', 'https://broker.eucaim.cancerimage.eu')
            self.cn_domain = fc.get('cn_domain', '')
            # root_crt_pem: NAME of the file containing the broker root CA (raw PEM).
            # It is pre-filled by default with the file bundled with the installer.
            self.root_crt_pem = fc.get('root_crt_pem', os.path.join(_certs_dir, 'beam-root-ca.pem'))
            # proxy_private_key_pem: OUTPUT file for this node's beam-proxy private key.
            # If empty or the file is missing, the installer generates a fresh
            # key + CSR with openssl during install_fed_search.
            self.proxy_private_key_pem = fc.get('proxy_private_key_pem', os.path.join(_certs_dir, 'proxy.priv.pem'))

    class Guacamole:
        def __init__(self, gc: dict):
            if 'password' not in gc:
                raise ValueError("Missing required guacamole config key: 'password'")
            if 'user_creator_password' not in gc or not gc['user_creator_password']:
                raise ValueError("Missing required guacamole config key: 'user_creator_password'")

            self.db_password = gc['password']
            self.username = gc.get('username', 'guacamole')
            self.database = gc.get('database', 'guacamole')
            self.admin_password = gc.get('adminPassword', '')
            self.user_creator_password = str(gc['user_creator_password']).strip()

    class Jobman:
        def __init__(self, jb: dict):
            # Optional override for the JSON object at settings.job.resources
            # embedded in jobman-service/config-ws.yaml ConfigMap.
            self.ws_job_resources = jb.get('ws_job_resources')


def load_config(logger, config_file_path):
    if not os.path.exists(config_file_path):
        logger.error(f"ERROR: Configuration file not found at {config_file_path}")
        return None

    try:
        with open(config_file_path) as f:
            raw = yaml.safe_load(f)
    except Exception as e:
        logger.error(f"ERROR: Cannot load configuration from {config_file_path}: {e}")
        return None

    try:
        CONFIG = Config(raw)
    except ValueError as e:
        logger.error(f"Configuration error: {e}")
        return None

    return CONFIG
