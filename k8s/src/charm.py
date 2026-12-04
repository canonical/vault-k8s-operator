#!/usr/bin/env python3
# Copyright 2023 Canonical Ltd.
# See LICENSE file for licensing details.

"""Charm for Vault running on Kubernetes.

For more information on Vault, please visit https://www.vaultproject.io/.
"""

import json
import logging
import signal
import socket
from itertools import chain
from typing import Any, Generator

from charmlibs.interfaces.tls_certificates import (
    CertificateRequestAttributes,
    Mode,
    ProviderCapabilities,
    TLSCertificatesProvidesV4,
    TLSCertificatesRequiresV4,
)
from charms.data_platform_libs.v0.s3 import S3Requirer
from charms.grafana_k8s.v0.grafana_dashboard import GrafanaDashboardProvider
from charms.loki_k8s.v1.loki_push_api import LogForwarder
from charms.observability_libs.v0.kubernetes_compute_resources_patch import (
    KubernetesComputeResourcesPatch,
    ResourceRequirements,
    adjust_resource_requirements,
)
from charms.prometheus_k8s.v0.prometheus_scrape import MetricsEndpointProvider
from charms.tempo_coordinator_k8s.v0.charm_tracing import trace_charm
from charms.tempo_coordinator_k8s.v0.tracing import TracingEndpointRequirer, charm_tracing_config
from charms.traefik_k8s.v1.ingress_per_unit import IngressPerUnitRequirer
from charms.traefik_k8s.v2.ingress import IngressPerAppRequirer
from charms.vault_k8s.v0.vault_kv import VaultKvClientDetachedEvent, VaultKvProvides
from ops import CharmBase, MaintenanceStatus, main, pebble
from ops.charm import ActionEvent, CollectStatusEvent, InstallEvent, RemoveEvent
from ops.framework import EventBase
from ops.model import ActiveStatus, BlockedStatus, ModelError, Relation, WaitingStatus
from ops.pebble import ChangeError, Layer
from vault.juju_facade import JujuFacade, NoSuchSecretError, SecretRemovedError, TransientJujuError
from vault.vault_autounseal import VaultAutounsealProvides, VaultAutounsealRequires
from vault.vault_client import (
    AppRole,
    AuditDeviceType,
    SecretsBackend,
    Token,
    VaultAuthenticationError,
    VaultClient,
    VaultClientError,
)
from vault.vault_helpers import (
    AutounsealConfiguration,
    ConfigAction,
    allowed_domains_config_is_valid,
    ca_key_type_config_is_valid,
    common_name_config_is_valid,
    config_file_content_matches,
    get_ca_key_algorithm_and_size,
    get_config_action,
    get_env_var,
    render_vault_config_file,
    sans_dns_config_is_valid,
)
from vault.vault_managers import (
    TLS_CERTIFICATE_ACCESS_RELATION_NAME,
    TLS_CERTIFICATES_ACME_RELATION_NAME,
    TLS_CERTIFICATES_PKI_RELATION_NAME,
    ACMEManager,
    AutounsealProviderManager,
    AutounsealRequirerManager,
    BackupManager,
    File,
    KVManager,
    ManagerError,
    PKIManager,
    RaftManager,
    TLSManager,
    VaultCertsError,
)

from container import Container

logger = logging.getLogger(__name__)

APPROLE_ROLE_NAME = "charm"
AUTOUNSEAL_MOUNT_PATH = "charm-autounseal"
AUTOUNSEAL_PROVIDES_RELATION_NAME = "vault-autounseal-provides"
AUTOUNSEAL_REQUIRES_RELATION_NAME = "vault-autounseal-requires"
CHARM_POLICY_NAME = "charm-access"
CHARM_POLICY_PATH = "src/templates/charm_policy.hcl"
CONFIG_TEMPLATE_DIR_PATH = "src/templates/"
CONFIG_TEMPLATE_NAME = "vault.hcl.j2"
CONTAINER_NAME = "vault"
CONTAINER_TLS_FILE_DIRECTORY_PATH = "/vault/certs"
KV_RELATION_NAME = "vault-kv"
LOG_FORWARDING_RELATION_NAME = "logging"
PEER_RELATION_NAME = "vault-peers"
LEADER_NODE_API_ADDRESS_KEY = "leader_node_api_address"
PKI_MOUNT = "charm-pki"
ACME_MOUNT = "charm-acme"
PKI_RELATION_NAME = "vault-pki"
PKI_ROLE_NAME = "charm"
ACME_ROLE_NAME = "charm"
PROMETHEUS_ALERT_RULES_PATH = "./src/prometheus_alert_rules"
S3_RELATION_NAME = "s3-parameters"
VAULT_CHARM_APPROLE_SECRET_LABEL = "vault-approle-auth-details"
VAULT_CONFIG_FILE_PATH = "/vault/config/vault.hcl"
VAULT_STORAGE_PATH = "/vault/raft"
INGRESS_PER_APP_RELATION_NAME = "ingress"
INGRESS_PER_UNIT_RELATION_NAME = "ingress-per-unit"


@trace_charm(
    tracing_endpoint="_tracing_endpoint",
    server_cert="_tracing_server_cert",
    extra_types=(TLSCertificatesProvidesV4,),
)
class VaultCharm(CharmBase):
    """Main class to handle Juju events for the vault-k8s charm."""

    VAULT_PORT = 8200
    VAULT_CLUSTER_PORT = 8201

    def __init__(self, *args: Any):
        super().__init__(*args)
        self._service_name = self._container_name = CONTAINER_NAME
        self.resources_patch = KubernetesComputeResourcesPatch(
            self,
            self._container_name,
            resource_reqs_func=self._resource_reqs_from_config,
        )
        self.juju_facade = JujuFacade(self)
        self._container = Container(container=self.unit.get_container(self._container_name))
        self.unit.set_ports(self.VAULT_PORT)
        self.vault_kv = VaultKvProvides(self, KV_RELATION_NAME)
        self.vault_pki = TLSCertificatesProvidesV4(
            charm=self,
            relationship_name=PKI_RELATION_NAME,
            provider_capabilities=self._get_pki_provider_capabilities(),
        )
        pki_certificate_request = self._get_pki_certificate_request()
        pki_key_algorithm, pki_key_size = get_ca_key_algorithm_and_size(
            self.juju_facade.get_string_config("pki_ca_key_type")
        )
        self.tls_certificates_pki = TLSCertificatesRequiresV4(
            charm=self,
            relationship_name=TLS_CERTIFICATES_PKI_RELATION_NAME,
            certificate_requests=[pki_certificate_request] if pki_certificate_request else [],
            mode=Mode.APP,
            refresh_events=[self.on.config_changed],
            key_algorithm=pki_key_algorithm,
            key_size=pki_key_size,
        )
        acme_certificate_request = self._get_acme_certificate_request()
        acme_key_algorithm, acme_key_size = get_ca_key_algorithm_and_size(
            self.juju_facade.get_string_config("acme_ca_key_type")
        )
        self.tls_certificates_acme = TLSCertificatesRequiresV4(
            charm=self,
            relationship_name=TLS_CERTIFICATES_ACME_RELATION_NAME,
            certificate_requests=[acme_certificate_request] if acme_certificate_request else [],
            mode=Mode.APP,
            refresh_events=[self.on.config_changed],
            key_algorithm=acme_key_algorithm,
            key_size=acme_key_size,
        )
        self.tracing = TracingEndpointRequirer(self, protocols=["otlp_http"])
        self._tracing_endpoint, self._tracing_server_cert = charm_tracing_config(
            self.tracing, cert_path=None
        )
        self.vault_autounseal_provides = VaultAutounsealProvides(
            self, AUTOUNSEAL_PROVIDES_RELATION_NAME
        )
        self.vault_autounseal_requires = VaultAutounsealRequires(
            self, AUTOUNSEAL_REQUIRES_RELATION_NAME
        )
        self.grafana_dashboards = GrafanaDashboardProvider(self)
        self._metrics_endpoint = MetricsEndpointProvider(
            self,
            jobs=[
                {
                    "scheme": "https",
                    "tls_config": {"insecure_skip_verify": True},
                    "metrics_path": "/v1/sys/metrics",
                    "static_configs": [{"targets": [f"*:{self.VAULT_PORT}"]}],
                }
            ],
            alert_rules_path=PROMETHEUS_ALERT_RULES_PATH,
        )
        self._logging = LogForwarder(
            charm=self,
            relation_name=LOG_FORWARDING_RELATION_NAME,
        )
        access_sans_dns = self.juju_facade.get_string_config("access_sans_dns")
        access_sans_dns_list = [socket.getfqdn()]
        if access_sans_dns:
            if not sans_dns_config_is_valid(access_sans_dns):
                logger.warning("access_sans_dns is not valid, it must be a comma separated list")
                access_sans_dns_list = []
            else:
                access_sans_dns_list.extend([name.strip() for name in access_sans_dns.split(",")])
        ip_addresses: set[str] = set(self.juju_facade.get_bind_addresses(PEER_RELATION_NAME))
        ip_addresses.update(self.juju_facade.get_ingress_addresses(PEER_RELATION_NAME))
        self.tls = TLSManager(
            charm=self,
            workload=self._container,  # type: ignore[arg-type]
            service_name=self._container_name,
            tls_directory_path=CONTAINER_TLS_FILE_DIRECTORY_PATH,
            common_name=self._ingress_address if self._ingress_address else "",
            sans_dns=frozenset(access_sans_dns_list),
            sans_ip=frozenset(ip_addresses),
            country_name=self.juju_facade.get_string_config("access_country_name"),
            state_or_province_name=self.juju_facade.get_string_config(
                "access_state_or_province_name"
            ),
            locality_name=self.juju_facade.get_string_config("access_locality_name"),
            organization=self.juju_facade.get_string_config("access_organization"),
            organizational_unit=self.juju_facade.get_string_config("access_organizational_unit"),
            email_address=self.juju_facade.get_string_config("access_email_address"),
        )
        self.ingress_per_app = IngressPerAppRequirer(
            charm=self,
            port=self.VAULT_PORT,
            strip_prefix=True,
            scheme=lambda: "https",
            relation_name=INGRESS_PER_APP_RELATION_NAME,
        )
        self.ingress_per_unit = IngressPerUnitRequirer(
            self,
            relation_name=INGRESS_PER_UNIT_RELATION_NAME,
            port=self.VAULT_PORT,
            strip_prefix=True,
            redirect_https=True,
            scheme=lambda: "https",
        )
        self.s3_requirer = S3Requirer(self, S3_RELATION_NAME)

        configure_events = [
            self.on.update_status,
            self.on.vault_pebble_ready,
            self.on.config_changed,
            self.on[PEER_RELATION_NAME].relation_created,
            self.on[PEER_RELATION_NAME].relation_changed,
            self.on.vault_pki_relation_changed,
            self.on.tls_certificates_pki_relation_joined,
            self.tls_certificates_pki.on.certificate_available,
            self.vault_autounseal_requires.on.vault_autounseal_details_ready,
            self.vault_autounseal_provides.on.vault_autounseal_requirer_relation_created,
            self.vault_autounseal_requires.on.vault_autounseal_provider_relation_broken,
            self.vault_autounseal_provides.on.vault_autounseal_requirer_relation_broken,
            self.vault_kv.on.new_vault_kv_client_attached,
        ]
        for event in configure_events:
            self.framework.observe(event, self._configure)
        self.framework.observe(self.on.install, self._on_install)
        self.framework.observe(self.on.collect_unit_status, self._on_collect_status)
        self.framework.observe(self.on.remove, self._on_remove)
        self.framework.observe(self.on.authorize_charm_action, self._on_authorize_charm_action)
        self.framework.observe(self.on.create_backup_action, self._on_create_backup_action)
        self.framework.observe(self.on.list_backups_action, self._on_list_backups_action)
        self.framework.observe(self.on.restore_backup_action, self._on_restore_backup_action)
        self.framework.observe(self.on.bootstrap_raft_action, self._on_bootstrap_raft_action)
        self.framework.observe(
            self.vault_kv.on.vault_kv_client_detached, self._on_vault_kv_client_detached
        )

    @property
    def _resource_config_is_set(self) -> bool:
        """Return whether any resource limit/request config options are set."""
        resource_config_keys = ("cpu-limit", "memory-limit", "cpu-request", "memory-request")
        return any(self.juju_facade.get_string_config(key) for key in resource_config_keys)

    def _resource_reqs_from_config(self) -> ResourceRequirements:
        limits = {
            k: v
            for k, v in {
                "cpu": self.juju_facade.get_string_config("cpu-limit"),
                "memory": self.juju_facade.get_string_config("memory-limit"),
            }.items()
            if v is not None and v != ""
        }
        requests = {
            k: v
            for k, v in {
                "cpu": self.juju_facade.get_string_config("cpu-request"),
                "memory": self.juju_facade.get_string_config("memory-request"),
            }.items()
            if v is not None and v != ""
        }
        return adjust_resource_requirements(limits, requests, adhere_to_requests=True)

    def _on_install(self, event: InstallEvent):
        """Handle the install charm event."""
        if not self._container.can_connect():
            event.defer()
            return
        self._delete_vault_data()

    def _on_collect_status(self, event: CollectStatusEvent):  # noqa: C901
        """Handle the collect status event."""
        if self._resource_config_is_set and not self.resources_patch.is_ready():
            if isinstance(self.resources_patch.get_status(), WaitingStatus):
                event.add_status(
                    WaitingStatus(
                        "Waiting for resources patch to be ready. Please monitor the logs for errors."
                    )
                )
            elif isinstance(self.resources_patch.get_status(), BlockedStatus):
                event.add_status(
                    BlockedStatus(
                        "Failed to apply resources patch. Please monitor the logs for errors."
                    )
                )
            return
        if self.juju_facade.relation_exists(TLS_CERTIFICATE_ACCESS_RELATION_NAME):
            if not sans_dns_config_is_valid(self.juju_facade.get_string_config("access_sans_dns")):
                event.add_status(
                    BlockedStatus(
                        "Config value for access_sans_dns is not valid, it must be a comma separated list"
                    )
                )
                return
        pki_config_needed = self.juju_facade.relation_exists(
            TLS_CERTIFICATES_PKI_RELATION_NAME
        ) or self.juju_facade.relation_exists(PKI_RELATION_NAME)
        if pki_config_needed:
            if self.juju_facade.relation_exists(
                TLS_CERTIFICATES_PKI_RELATION_NAME
            ) and not ca_key_type_config_is_valid(
                self.juju_facade.get_string_config("pki_ca_key_type")
            ):
                event.add_status(BlockedStatus("pki_ca_key_type config is not valid"))
                return
            if not common_name_config_is_valid(
                self.juju_facade.get_string_config("pki_ca_common_name")
            ):
                event.add_status(
                    BlockedStatus(
                        "pki_ca_common_name is not set in the charm config, cannot configure PKI secrets engine"
                    )
                )
                return
            if not allowed_domains_config_is_valid(
                self.juju_facade.get_string_config("pki_allowed_domains")
            ):
                event.add_status(
                    BlockedStatus(
                        "Config value for pki_allowed_domains is not valid, it must be a comma separated list"
                    )
                )
                return
            if not sans_dns_config_is_valid(self.juju_facade.get_string_config("pki_ca_sans_dns")):
                event.add_status(
                    BlockedStatus(
                        "Config value for pki_ca_sans_dns is not valid, it must be a comma separated list"
                    )
                )
                return
        if self.juju_facade.relation_exists(TLS_CERTIFICATES_ACME_RELATION_NAME):
            if not ca_key_type_config_is_valid(
                self.juju_facade.get_string_config("acme_ca_key_type")
            ):
                event.add_status(BlockedStatus("acme_ca_key_type config is not valid"))
                return
            if not common_name_config_is_valid(
                self.juju_facade.get_string_config("acme_ca_common_name")
            ):
                event.add_status(
                    BlockedStatus(
                        "acme_ca_common_name is not set in the charm config, cannot configure ACME server"
                    )
                )
                return
            if not allowed_domains_config_is_valid(
                self.juju_facade.get_string_config("acme_allowed_domains")
            ):
                event.add_status(
                    BlockedStatus(
                        "Config value for acme_allowed_domains is not valid, it must be a comma separated list"
                    )
                )
                return
            if not sans_dns_config_is_valid(
                self.juju_facade.get_string_config("acme_ca_sans_dns")
            ):
                event.add_status(
                    BlockedStatus(
                        "Config value for acme_ca_sans_dns is not valid, it must be a comma separated list"
                    )
                )
                return
        if not self._log_level_is_valid(self._get_log_level()):
            event.add_status(BlockedStatus("log_level config is not valid"))
            return
        if not self._container.can_connect():
            event.add_status(WaitingStatus("Waiting to be able to connect to vault unit"))
            return
        if not self.juju_facade.relation_exists(PEER_RELATION_NAME):
            event.add_status(WaitingStatus("Waiting for peer relation"))
            return
        if not self._ingress_address:
            event.add_status(WaitingStatus("Waiting for ingress address to be available"))
            return
        if not self.unit.is_leader() and not self._get_leader_node_api_address():
            event.add_status(WaitingStatus("Waiting for the leader unit to share its address"))
            return
        if self._autounseal_details_pending():
            event.add_status(WaitingStatus("Waiting for auto-unseal details"))
            return
        if self.tls.access_certificate_requires_trusted_ca():
            event.add_status(
                BlockedStatus(
                    "Access certificate requires a trusted root CA via `receive-ca-cert`"
                )
            )
            return
        if not self.tls.tls_file_available_in_charm(File.CA):
            event.add_status(
                WaitingStatus("Waiting for CA certificate to be accessible in the charm")
            )
            return
        if (
            not self.unit.is_leader()
            and not self._uses_tls_access_relation
            and not self.tls.ca_certificate_secret_exists()
        ):
            event.add_status(WaitingStatus("Waiting for CA certificate secret"))
            return
        if not self.unit.is_leader() and not self.tls.tls_file_pushed_to_workload(File.CA):
            event.add_status(WaitingStatus("Waiting for CA certificate to be shared"))
            return
        try:
            vault = VaultClient(
                url=self._api_address, ca_cert_path=self.tls.get_tls_file_path_in_charm(File.CA)
            )
        except TransientJujuError as e:
            event.add_status(WaitingStatus(e.message))
            return
        if not vault.is_api_available():
            event.add_status(WaitingStatus("Waiting for vault to be available"))
            return
        if not vault.is_initialized():
            if vault.is_seal_type_transit():
                event.add_status(BlockedStatus("Please initialize Vault"))
                return

            event.add_status(
                BlockedStatus("Please initialize Vault or integrate with an auto-unseal provider")
            )
            return
        try:
            if vault.is_sealed():
                if vault.needs_migration():
                    event.add_status(BlockedStatus("Please migrate Vault"))
                    return
                if vault.is_seal_type_transit():
                    event.add_status(WaitingStatus("Waiting for transit auto-unseal"))
                    return
                event.add_status(BlockedStatus("Please unseal Vault"))
                return
        except VaultClientError:
            event.add_status(MaintenanceStatus("Seal check failed, waiting for Vault to recover"))
            return
        if not (approle := self._get_approle_auth_secret()):
            event.add_status(
                BlockedStatus("Please authorize charm (see `authorize-charm` action)")
            )
            return
        try:
            if not vault.authenticate(approle):
                event.add_status(WaitingStatus("Waiting for Vault to become available"))
                return
        except VaultAuthenticationError:
            event.add_status(
                BlockedStatus("Please authorize charm (see `authorize-charm` action)")
            )
            return
        if not vault.is_active_or_standby():
            event.add_status(WaitingStatus("Waiting for vault to finish raft leader election"))
            return
        if pki_config_needed and not vault.is_pki_role_created(
            role=PKI_ROLE_NAME, mount=PKI_MOUNT
        ):
            event.add_status(WaitingStatus("Waiting for the PKI secrets engine to be configured"))
            return
        event.add_status(ActiveStatus())

    def _configure(self, _: EventBase) -> None:  # noqa: C901
        """Handle config-changed event.

        Configures pebble layer, sets the unit address in the peer relation, starts the vault
        service, and unseals Vault.
        """
        if not self._container.can_connect():
            return
        if self._resource_config_is_set and not self.resources_patch.is_ready():
            return
        if not self.juju_facade.relation_exists(PEER_RELATION_NAME):
            return
        if not self._ingress_address:
            return
        if not self._uses_tls_access_relation and not self.tls.ca_certificate_secret_exists():
            return
        if not self.tls.tls_file_pushed_to_workload(File.CA):
            return
        if not self.tls.tls_file_pushed_to_workload(File.CERT):
            return
        if not self.tls.tls_file_pushed_to_workload(File.KEY):
            return
        if not self._log_level_is_valid(self._get_log_level()):
            return
        # If we are not the leader, we need to wait until the leader
        # has shared its address in the peer relation to be able to
        # join the cluster.
        if not self.juju_facade.is_leader and not self._get_leader_node_api_address():
            logger.debug("Not leader and the leader has not shared its address yet")
            return
        # Starting without the transit seal would make Vault use the Shamir seal.
        if self._autounseal_details_pending():
            logger.debug("Waiting for auto-unseal details before starting Vault")
            return

        self._set_peer_relation_node_api_address()
        self._generate_vault_config_file()
        self._set_pebble_plan()
        try:
            vault = VaultClient(
                url=self._api_address, ca_cert_path=self.tls.get_tls_file_path_in_charm(File.CA)
            )
        except VaultCertsError as e:
            logger.error("Failed to get TLS file path: %s", e)
            return
        except TransientJujuError:
            # We get a transient error when the storage is not yet attached.
            return

        if not vault.is_available_initialized_and_unsealed():
            try:
                if vault.is_api_available() and vault.is_initialized() and vault.is_sealed():
                    if vault.is_seal_type_transit():
                        logger.info(
                            "Vault is sealed with transit seal type, "
                            "restarting to trigger auto-unseal"
                        )
                        self._container.restart(self._service_name)
            except (VaultClientError, pebble.Error):
                pass
            return
        if not self._authenticate_vault_client(vault):
            return
        if not vault.is_active_or_standby():
            return
        self._configure_pki_secrets_engine(vault)
        self._configure_acme_server(vault)
        self._sync_vault_autounseal(vault)
        self._sync_vault_kv(vault)
        self._sync_vault_pki(vault)

        if vault.is_active_or_standby() and not vault.is_raft_cluster_healthy():
            # Log if a raft node starts reporting unhealthy
            logger.warning(
                "Raft cluster is not healthy. %s",
                vault.get_raft_cluster_state(),
            )

    def _on_remove(self, event: RemoveEvent):
        """Handle remove charm event.

        Removes the vault service and the raft data and removes the node from the raft cluster.
        """
        if not self._container.can_connect():
            return
        self._remove_node_from_raft_cluster()
        if self._vault_service_is_running():
            try:
                self._container.stop(self._service_name)
            except (ChangeError, pebble.Error):
                logger.warning("Failed to stop Vault service")
                pass
        self._delete_vault_data()

    def _remove_node_from_raft_cluster(self):
        """Remove the node from the raft cluster."""
        vault = VaultClient(url=self._api_address, ca_cert_path=None)
        if not vault.is_available_initialized_and_unsealed():
            return
        self._authenticate_vault_client(vault)
        if vault.is_node_in_raft_peers(self._node_id) and vault.get_num_raft_peers() > 1:
            vault.remove_raft_node(self._node_id)

    def _on_vault_kv_client_detached(self, event: VaultKvClientDetachedEvent):
        KVManager.remove_unit_credentials(self.juju_facade, event.unit_name)

    def _configure_pki_secrets_engine(self, vault: VaultClient) -> None:
        if not common_name_config_is_valid(
            self.juju_facade.get_string_config("pki_ca_common_name")
        ):
            logger.warning(
                "pki_ca_common_name is not set in the charm config, not configuring PKI secrets engine"
            )
            return
        if not allowed_domains_config_is_valid(
            self.juju_facade.get_string_config("pki_allowed_domains")
        ):
            logger.warning(
                "pki_ca_allowed_domains has invalid value, must be a comma separated list, skipping PKI secrets engine configuration"
            )
            return
        if not sans_dns_config_is_valid(self.juju_facade.get_string_config("pki_ca_sans_dns")):
            logger.warning(
                "pki_ca_sans_dns has invalid value, must be a comma separated list, skipping PKI secrets engine configuration"
            )
            return
        certificate_request = self._get_pki_certificate_request()
        if not certificate_request:
            return
        # Pass tls_certificates_pki only if relation exists; PKIManager derives mode from this
        tls_certificates_pki = (
            self.tls_certificates_pki
            if self.juju_facade.relation_exists(TLS_CERTIFICATES_PKI_RELATION_NAME)
            else None
        )
        manager = PKIManager(
            charm=self,
            vault_client=vault,
            certificate_request_attributes=certificate_request,
            mount_point=PKI_MOUNT,
            role_name=PKI_ROLE_NAME,
            vault_pki=self.vault_pki,
            tls_certificates_pki=tls_certificates_pki,
            allowed_domains=self.juju_facade.get_string_config("pki_allowed_domains"),
            allow_bare_domains=self.juju_facade.get_bool_config("pki_allow_bare_domains"),
            allow_subdomains=self.juju_facade.get_bool_config("pki_allow_subdomains"),
            allow_wildcard_certificates=self.juju_facade.get_bool_config(
                "pki_allow_wildcard_certificates"
            ),
            allow_any_name=self.juju_facade.get_bool_config("pki_allow_any_name"),
            allow_ip_sans=self.juju_facade.get_bool_config("pki_allow_ip_sans"),
            organization=self.juju_facade.get_string_config("pki_organization"),
            organizational_unit=self.juju_facade.get_string_config("pki_organizational_unit"),
            country=self.juju_facade.get_string_config("pki_country"),
            province=self.juju_facade.get_string_config("pki_province"),
            locality=self.juju_facade.get_string_config("pki_locality"),
            self_signed_ca_validity_hours=self.juju_facade.get_int_config(
                "pki_self_signed_ca_validity"
            )
            or 87600,
        )
        manager.configure()

    def _get_pki_provider_capabilities(self) -> ProviderCapabilities | None:
        """Build the capabilities advertised to `vault-pki` requirers.

        Returns None when PKI is not configured (no common name), so requirers
        see the capabilities as unavailable rather than an assumed default.
        """
        common_name = self.juju_facade.get_string_config("pki_ca_common_name")
        if not common_name_config_is_valid(common_name):
            return None
        return PKIManager.build_provider_capabilities(
            common_name=common_name,
            allowed_domains=self.juju_facade.get_string_config("pki_allowed_domains"),
            allow_subdomains=self.juju_facade.get_bool_config("pki_allow_subdomains"),
            allow_wildcard_certificates=self.juju_facade.get_bool_config(
                "pki_allow_wildcard_certificates"
            ),
            allow_any_name=self.juju_facade.get_bool_config("pki_allow_any_name"),
            allow_ip_sans=self.juju_facade.get_bool_config("pki_allow_ip_sans"),
        )

    def _get_pki_certificate_request(self) -> CertificateRequestAttributes | None:
        if self.juju_facade.relation_exists(
            TLS_CERTIFICATES_PKI_RELATION_NAME
        ) and not ca_key_type_config_is_valid(
            self.juju_facade.get_string_config("pki_ca_key_type")
        ):
            logger.warning("pki_ca_key_type is not valid")
            return None
        common_name = self.juju_facade.get_string_config("pki_ca_common_name")
        if not common_name:
            logger.warning("pki_ca_common_name is not set in the charm config")
            return None
        sans_dns = self.juju_facade.get_string_config("pki_ca_sans_dns")
        if not sans_dns_config_is_valid(sans_dns):
            logger.warning("pki_ca_sans_dns is not valid")
            return None
        if sans_dns:
            sans_dns = [name.strip() for name in sans_dns.split(",")]
        return CertificateRequestAttributes(
            common_name=common_name,
            sans_dns=frozenset(sans_dns) if sans_dns else frozenset(),
            country_name=self.juju_facade.get_string_config("pki_ca_country_name")
            if self.juju_facade.get_string_config("pki_ca_country_name")
            else None,
            state_or_province_name=self.juju_facade.get_string_config(
                "pki_ca_state_or_province_name"
            )
            if self.juju_facade.get_string_config("pki_ca_state_or_province_name")
            else None,
            locality_name=self.juju_facade.get_string_config("pki_ca_locality_name")
            if self.juju_facade.get_string_config("pki_ca_locality_name")
            else None,
            organization=self.juju_facade.get_string_config("pki_ca_organization")
            if self.juju_facade.get_string_config("pki_ca_organization")
            else None,
            organizational_unit=self.juju_facade.get_string_config("pki_ca_organizational_unit")
            if self.juju_facade.get_string_config("pki_ca_organizational_unit")
            else None,
            email_address=self.juju_facade.get_string_config("pki_ca_email_address")
            if self.juju_facade.get_string_config("pki_ca_email_address")
            else None,
            is_ca=True,
        )

    def _get_acme_certificate_request(self) -> CertificateRequestAttributes | None:
        if not ca_key_type_config_is_valid(self.juju_facade.get_string_config("acme_ca_key_type")):
            logger.warning("acme_ca_key_type is not valid")
            return None
        common_name = self.juju_facade.get_string_config("acme_ca_common_name")
        if not common_name:
            logger.warning("acme_ca_common_name is not set in the charm config")
            return None
        sans_dns = self.juju_facade.get_string_config("acme_ca_sans_dns")
        if not sans_dns_config_is_valid(sans_dns):
            logger.warning("acme_ca_sans_dns is not valid")
            return None
        if sans_dns:
            sans_dns = [name.strip() for name in sans_dns.split(",")]
        return CertificateRequestAttributes(
            common_name=common_name,
            sans_dns=frozenset(sans_dns) if sans_dns else frozenset(),
            country_name=self.juju_facade.get_string_config("acme_ca_country_name")
            if self.juju_facade.get_string_config("acme_ca_country_name")
            else None,
            state_or_province_name=self.juju_facade.get_string_config(
                "acme_ca_state_or_province_name"
            )
            if self.juju_facade.get_string_config("acme_ca_state_or_province_name")
            else None,
            locality_name=self.juju_facade.get_string_config("acme_ca_locality_name")
            if self.juju_facade.get_string_config("acme_ca_locality_name")
            else None,
            organization=self.juju_facade.get_string_config("acme_ca_organization")
            if self.juju_facade.get_string_config("acme_ca_organization")
            else None,
            organizational_unit=self.juju_facade.get_string_config("acme_ca_organizational_unit")
            if self.juju_facade.get_string_config("acme_ca_organizational_unit")
            else None,
            email_address=self.juju_facade.get_string_config("acme_ca_email_address")
            if self.juju_facade.get_string_config("acme_ca_email_address")
            else None,
            is_ca=True,
        )

    def _configure_acme_server(self, vault: VaultClient) -> None:
        if not common_name_config_is_valid(
            self.juju_facade.get_string_config("acme_ca_common_name")
        ):
            logger.warning(
                "acme_ca_common_name has invalid value, skipping ACME server configuration"
            )
            return
        if not allowed_domains_config_is_valid(
            self.juju_facade.get_string_config("acme_allowed_domains")
        ):
            logger.warning(
                "acme_allowed_domains has invalid value, must be a comma separated list, skipping PKI secrets engine configuration"
            )
            return
        if not sans_dns_config_is_valid(self.juju_facade.get_string_config("acme_ca_sans_dns")):
            logger.warning(
                "acme_ca_sans_dns has invalid value, must be a comma separated list, skipping PKI secrets engine configuration"
            )
            return
        certificate_request = self._get_acme_certificate_request()
        if not certificate_request:
            return
        manager = ACMEManager(
            charm=self,
            vault_client=vault,
            mount_point=ACME_MOUNT,
            tls_certificates_acme=self.tls_certificates_acme,
            certificate_request_attributes=certificate_request,
            role_name=ACME_ROLE_NAME,
            vault_address=f"https://{self._ingress_address}:{self.VAULT_PORT}",
            allowed_domains=self.juju_facade.get_string_config("acme_allowed_domains"),
            allow_bare_domains=self.juju_facade.get_bool_config("acme_allow_bare_domains"),
            allow_subdomains=self.juju_facade.get_bool_config("acme_allow_subdomains"),
            allow_wildcard_certificates=self.juju_facade.get_bool_config(
                "acme_allow_wildcard_certificates"
            ),
            allow_any_name=self.juju_facade.get_bool_config("acme_allow_any_name"),
            allow_ip_sans=self.juju_facade.get_bool_config("acme_allow_ip_sans"),
            organization=self.juju_facade.get_string_config("acme_organization"),
            organizational_unit=self.juju_facade.get_string_config("acme_organizational_unit"),
            country=self.juju_facade.get_string_config("acme_country"),
            province=self.juju_facade.get_string_config("acme_province"),
            locality=self.juju_facade.get_string_config("acme_locality"),
        )
        manager.configure()

    def _sync_vault_autounseal(self, vault_client: VaultClient) -> None:
        """Sync the vault autounseal relation."""
        if not self.unit.is_leader():
            logger.debug("Only leader unit can handle a vault-autounseal request")
            return
        autounseal_provider_manager = AutounsealProviderManager(
            charm=self,
            client=vault_client,
            provides=self.vault_autounseal_provides,
            ca_cert=self.tls.pull_tls_file_from_workload(File.CA),
            mount_path=AUTOUNSEAL_MOUNT_PATH,
        )
        outstanding_relations = autounseal_provider_manager.get_outstanding_requests()
        if outstanding_relations:
            vault_client.enable_secrets_engine(
                SecretsBackend.TRANSIT, autounseal_provider_manager.mount_path
            )
        for relation in outstanding_relations:
            relation_address = self._get_relation_api_address(relation)
            if not relation_address:
                logger.warning("Relation address not found for relation %s", relation.id)
                continue
            autounseal_provider_manager.create_credentials(relation, relation_address)
        autounseal_provider_manager.clean_up_credentials()

    def _sync_vault_pki(self, vault: VaultClient) -> None:
        """Goes through all the vault-pki relations and sends necessary TLS certificate."""
        if not common_name_config_is_valid(
            self.juju_facade.get_string_config("pki_ca_common_name")
        ):
            return
        if not allowed_domains_config_is_valid(
            self.juju_facade.get_string_config("pki_ca_allowed_domains")
        ):
            return
        if not sans_dns_config_is_valid(self.juju_facade.get_string_config("pki_ca_sans_dns")):
            return
        certificate_request = self._get_pki_certificate_request()
        if not certificate_request:
            return
        # Pass tls_certificates_pki only if relation exists; PKIManager derives mode from this
        tls_certificates_pki = (
            self.tls_certificates_pki
            if self.juju_facade.relation_exists(TLS_CERTIFICATES_PKI_RELATION_NAME)
            else None
        )
        manager = PKIManager(
            charm=self,
            vault_client=vault,
            certificate_request_attributes=certificate_request,
            mount_point=PKI_MOUNT,
            role_name=PKI_ROLE_NAME,
            vault_pki=self.vault_pki,
            tls_certificates_pki=tls_certificates_pki,
            allowed_domains=self.juju_facade.get_string_config("pki_allowed_domains"),
            allow_bare_domains=self.juju_facade.get_bool_config("pki_allow_bare_domains"),
            allow_subdomains=self.juju_facade.get_bool_config("pki_allow_subdomains"),
            allow_wildcard_certificates=self.juju_facade.get_bool_config(
                "pki_allow_wildcard_certificates"
            ),
            allow_any_name=self.juju_facade.get_bool_config("pki_allow_any_name"),
            allow_ip_sans=self.juju_facade.get_bool_config("pki_allow_ip_sans"),
            organization=self.juju_facade.get_string_config("pki_organization"),
            organizational_unit=self.juju_facade.get_string_config("pki_organizational_unit"),
            country=self.juju_facade.get_string_config("pki_country"),
            province=self.juju_facade.get_string_config("pki_province"),
            locality=self.juju_facade.get_string_config("pki_locality"),
            self_signed_ca_validity_hours=self.juju_facade.get_int_config(
                "pki_self_signed_ca_validity"
            )
            or 87600,
        )
        manager.sync()

    def _sync_vault_kv(self, vault: VaultClient) -> None:
        """Goes through all the vault-kv relations and sends necessary KV information."""
        if not self.juju_facade.is_leader:
            logger.debug("Only leader unit can handle a vault-kv request")
            return
        ca_certificate = self.tls.pull_tls_file_from_workload(File.CA)
        if not ca_certificate:
            logger.debug("Vault CA certificate not available")
            return
        manager = KVManager(self, vault, self.vault_kv, ca_certificate)

        kv_requests = self.vault_kv.get_kv_requests()
        for kv_request in kv_requests:
            if not (vault_url := self._get_relation_api_address(kv_request.relation)):
                logger.debug("Failed to get Vault URL for relation %s", kv_request.relation.id)
                continue
            manager.generate_credentials_for_requirer(
                relation=kv_request.relation,
                app_name=kv_request.app_name,
                unit_name=kv_request.unit_name,
                mount_suffix=kv_request.mount_suffix,
                egress_subnets=kv_request.egress_subnets,
                nonce=kv_request.nonce,
                vault_url=vault_url,
            )

    def _on_authorize_charm_action(self, event: ActionEvent) -> None:
        """Handle the authorize-charm action.

        Grants the charm access to interact with Vault
        """
        if not self.unit.is_leader():
            event.fail("This action must be run on the leader unit.")
            return

        secret_id = event.params.get("secret-id", "")
        try:
            if not (
                token := self.juju_facade.get_latest_secret_content(id=secret_id).get("token", "")
            ):
                logger.warning("Token not found in the secret when authorizing charm.")
                event.fail("Token not found in the secret. Please provide a valid token secret.")
                return
        except (NoSuchSecretError, SecretRemovedError):
            logger.warning(
                "Secret id provided could not be found by the charm when authorizing charm."
            )
            event.fail(
                "The secret id provided could not be found by the charm. Please grant the token secret to the charm."
            )
            return
        vault = VaultClient(self._api_address, self.tls.get_tls_file_path_in_charm(File.CA))
        try:
            if not vault.authenticate(Token(token)):
                logger.error("The token provided is not valid when authorizing charm.")
                event.fail(
                    "The token provided is not valid. Please use a Vault token with the appropriate permissions."
                )
                return
        except VaultAuthenticationError:
            logger.error("The token provided is not valid when authorizing charm.")
            event.fail(
                "The token provided is not valid. Please use a Vault token with the appropriate permissions."
            )
            return

        try:
            vault.enable_audit_device(device_type=AuditDeviceType.FILE, path="stdout")
            vault.enable_approle_auth_method()
            vault.create_or_update_policy_from_file(name=CHARM_POLICY_NAME, path=CHARM_POLICY_PATH)
            role_id = vault.create_or_update_approle(
                name=APPROLE_ROLE_NAME,
                policies=[CHARM_POLICY_NAME, "default"],
                token_ttl="1h",
                token_max_ttl="1h",
            )
            secret_id = vault.generate_role_secret_id(name=APPROLE_ROLE_NAME)
            self.juju_facade.set_app_secret_content(
                content={"role-id": role_id, "secret-id": secret_id},
                label=VAULT_CHARM_APPROLE_SECRET_LABEL,
                description="The authentication details for the charm's access to vault.",
            )
            event.set_results(
                {"result": "Charm authorized successfully. You may now remove the secret."}
            )
        except VaultClientError as e:
            logger.exception("Vault returned an error while authorizing the charm")
            event.fail(f"Vault returned an error while authorizing the charm: {str(e)}")

    def _on_bootstrap_raft_action(self, event: ActionEvent) -> None:
        """Bootstraps the raft cluster when a single node is present.

        This is useful when Vault has lost quorum. The application must first
        be reduced to a single unit.
        """
        try:
            manager = RaftManager(self, self._container, self._service_name, VAULT_STORAGE_PATH)  # type: ignore[arg-type]
            manager.bootstrap(self._node_id, self._api_address)
        except ManagerError as e:
            logger.error("Failed to bootstrap raft: %s", e)
            event.fail(message=f"Failed to bootstrap raft: {e}")
            return
        event.set_results({"result": "Raft cluster bootstrapped successfully."})

    def _on_create_backup_action(self, event: ActionEvent) -> None:
        """Handle the create-backup action.

        Creates a snapshot and stores it on S3 storage.
        Outputs the ID of the backup to the user.

        Args:
            event: ActionEvent
        """
        skip_verify: bool = event.params.get("skip-verify", False)

        try:
            vault_client = VaultClient(
                url=self._api_address,
                ca_cert_path=self.tls.get_tls_file_path_in_charm(File.CA),
            )
        except VaultCertsError as e:
            logger.warning("Failed to get Vault client: %s", e)
            event.fail(message="Failed to initialize Vault client.")
            return
        if (
            not self._authenticate_vault_client(vault_client)
            or not vault_client.is_active_or_standby()
        ):
            event.fail(message="Failed to initialize Vault client.")
            return
        try:
            manager = BackupManager(self, self.s3_requirer, S3_RELATION_NAME)
            backup_key = manager.create_backup(vault_client, skip_verify=skip_verify)
        except ManagerError as e:
            logger.error("Failed to create backup: %s", e)
            event.fail(message=f"Failed to create backup: {e}")
            return
        event.set_results({"backup-id": backup_key})

    def _on_list_backups_action(self, event: ActionEvent) -> None:
        """Handle the list-backups action.

        Lists all backups stored in S3 bucket.

        Args:
            event: ActionEvent
        """
        skip_verify: bool = event.params.get("skip-verify", False)

        try:
            manager = BackupManager(self, self.s3_requirer, S3_RELATION_NAME)
            backup_ids = manager.list_backups(skip_verify=skip_verify)
        except ManagerError as e:
            logger.error("Failed to list backups: %s", e)
            event.fail(message=f"Failed to list backups: {e}")
            return

        event.set_results({"backup-ids": json.dumps(backup_ids)})

    def _on_restore_backup_action(self, event: ActionEvent) -> None:
        """Handle the restore-backup action.

        Restores the snapshot with the provided ID.

        Args:
            event: ActionEvent
        """
        vault_client = self._get_active_vault_client()
        if not vault_client:
            event.fail(message="Failed to initialize an active Vault client.")
            return
        key = event.params.get("backup-id")
        # This should be enforced by Juju/charmcraft.yaml, but we assert here
        # to make the typechecker happy
        assert isinstance(key, str)
        skip_verify: bool = event.params.get("skip-verify", False)

        try:
            manager = BackupManager(self, self.s3_requirer, S3_RELATION_NAME)
            manager.restore_backup(vault_client, key, skip_verify=skip_verify)
        except ManagerError as e:
            logger.error("Failed to restore backup: %s", e)
            event.fail(message=f"Failed to restore backup: {e}")
            return

        event.set_results({"restored": event.params.get("backup-id")})

    def _delete_vault_data(self) -> None:
        """Delete Vault's data."""
        try:
            self._container.remove_path(path=f"{VAULT_STORAGE_PATH}/vault.db")
            logger.info("Removed Vault's main database")
        except (ValueError, pebble.Error):
            logger.info("No Vault database to remove")
        try:
            self._container.remove_path(path=f"{VAULT_STORAGE_PATH}/raft/raft.db")
            logger.info("Removed Vault's Raft database")
        except (ValueError, pebble.Error):
            logger.info("No Vault raft database to remove")

    def _vault_service_is_running(self) -> bool:
        """Check if the vault service is running."""
        try:
            return self._container.get_service(service_name=self._service_name).is_running()
        except (ModelError, pebble.Error):
            return False

    def _pebble_plan_is_applied(self) -> bool:
        """Check if the pebble plan is applied."""
        try:
            plan = self._container.get_plan()
        except pebble.Error:
            return False
        layer = self._vault_layer
        return plan.services == layer.services

    def _get_relation_api_address(self, relation: Relation) -> str | None:
        """Fetch the api address from relation and returns it.

        Example: "https://10.152.183.20:8200"
        """
        if not (ingress_address := self.juju_facade.get_ingress_address(relation=relation)):
            return None
        return f"https://{ingress_address}:{self.VAULT_PORT}"

    def _generate_vault_config_file(self) -> None:
        """Write the Vault config file and apply changes to a running Vault.

        If the config change can't be applied yet, the previous config is kept so that a
        later hook detects and applies the change.
        """
        retry_joins = [
            {
                "leader_api_addr": node_api_address,
                "leader_ca_cert_file": f"{CONTAINER_TLS_FILE_DIRECTORY_PATH}/{File.CA.name.lower()}.pem",
            }
            for node_api_address in self._get_raft_peer_api_addresses()
        ]

        content = render_vault_config_file(
            config_template_path=CONFIG_TEMPLATE_DIR_PATH,
            config_template_name=CONFIG_TEMPLATE_NAME,
            default_lease_ttl=self.juju_facade.get_string_config("default_lease_ttl"),
            max_lease_ttl=self.juju_facade.get_string_config("max_lease_ttl"),
            cluster_address=self._cluster_address,
            api_address=self._api_address,
            tcp_address=f"[::]:{self.VAULT_PORT}",
            tls_cert_file=f"{CONTAINER_TLS_FILE_DIRECTORY_PATH}/{File.CERT.name.lower()}.pem",
            tls_key_file=f"{CONTAINER_TLS_FILE_DIRECTORY_PATH}/{File.KEY.name.lower()}.pem",
            raft_storage_path=VAULT_STORAGE_PATH,
            node_id=self._node_id,
            retry_joins=retry_joins,
            autounseal_config=self._get_vault_autounseal_configuration(),
            log_level=self._get_log_level(),
        )
        existing_content = ""
        try:
            if self._container.exists(path=VAULT_CONFIG_FILE_PATH):
                existing_content_stringio = self._container.pull(path=VAULT_CONFIG_FILE_PATH)
                existing_content = existing_content_stringio.read()

            if config_file_content_matches(existing_content=existing_content, new_content=content):
                return
            # If the plan isn't applied, the service picks up the config when it's applied.
            if not (self._vault_service_is_running() and self._pebble_plan_is_applied()):
                self._push_config_file_to_workload(content=content)
                return
            action = get_config_action(existing_content, content, self._get_local_vault_client())
            self._push_config_file_to_workload(content=content)
            try:
                self._apply_config_action(action)
            except pebble.Error:
                self._push_config_file_to_workload(content=existing_content)
                raise
        except VaultClientError as e:
            logger.warning("Vault config change will be applied later: %s", e)
        except pebble.Error as e:
            logger.warning("Failed to configure Vault config file: %s", e)

    def _apply_config_action(self, action: ConfigAction) -> None:
        """Make the running Vault service apply its config file."""
        if action is ConfigAction.RESTART:
            logger.info("Restarting Vault to apply configuration changes")
            self._container.restart(self._service_name)
        elif action is ConfigAction.RELOAD:
            logger.info("Reloading Vault to apply configuration changes")
            self._container.send_signal(signal.SIGHUP, self._service_name)

    def _get_local_vault_client(self) -> VaultClient | None:
        """Return a client for this unit's Vault, or None if the CA isn't available yet."""
        try:
            return VaultClient(
                url=self._api_address, ca_cert_path=self.tls.get_tls_file_path_in_charm(File.CA)
            )
        except (VaultCertsError, TransientJujuError):
            return None

    def _get_log_level(self) -> str:
        """Return the log level config."""
        log_level = self.config.get("log_level")
        if not log_level or not isinstance(log_level, str):
            raise ValueError("Invalid config log_level")
        return log_level

    def _log_level_is_valid(self, log_level: str) -> bool:
        return log_level in ["trace", "debug", "info", "warn", "error"]

    def _get_vault_autounseal_token(self) -> str | None:
        autounseal_relation_details = self.vault_autounseal_requires.get_details()
        if not autounseal_relation_details:
            return None
        autounseal_requirer_manager = AutounsealRequirerManager(
            self, self.vault_autounseal_requires
        )
        provider_vault_token = autounseal_requirer_manager.get_provider_vault_token(
            autounseal_relation_details, self.tls.get_tls_file_path_in_charm(File.AUTOUNSEAL_CA)
        )
        return provider_vault_token

    def _get_vault_autounseal_configuration(self) -> AutounsealConfiguration | None:
        autounseal_relation_details = self.vault_autounseal_requires.get_details()
        if not autounseal_relation_details:
            return None
        self.tls.push_autounseal_ca_cert(autounseal_relation_details.ca_certificate)
        return AutounsealConfiguration(
            autounseal_relation_details.address,
            autounseal_relation_details.mount_path,
            autounseal_relation_details.key_name,
            self.tls.get_tls_file_path_in_workload(File.AUTOUNSEAL_CA),
        )

    def _push_config_file_to_workload(self, content: str):
        """Push the config file to the workload."""
        self._container.push(path=VAULT_CONFIG_FILE_PATH, source=content)
        logger.info("Pushed %s config file", VAULT_CONFIG_FILE_PATH)

    def _get_approle_auth_secret(self) -> AppRole | None:
        """Get the vault approle login details secret.

        Returns:
            AppRole: An AppRole object with role_id and secret_id set from the
                     values stored in the Juju secret, or None if the secret is
                     not found or either of the values are not set.
        """
        try:
            role_id, secret_id = self.juju_facade.get_secret_content_values(
                "role-id", "secret-id", label=VAULT_CHARM_APPROLE_SECRET_LABEL, refresh=True
            )
        except NoSuchSecretError:
            logger.warning("Approle secret not yet created")
            return None
        return AppRole(role_id, secret_id) if role_id and secret_id else None

    def _set_pebble_plan(self) -> None:
        """Set the pebble plan if different from the currently applied one."""
        try:
            plan: pebble.Plan = self._container.get_plan()
            layer = self._vault_layer
            if plan.services != layer.services:
                self._container.add_layer(self._container_name, layer, combine=True)
                self._container.replan()
                logger.info("Pebble layer added")
        except pebble.Error as e:
            logger.warning("Failed to set Pebble plan: %s", e)

    def _get_active_vault_client(self) -> VaultClient | None:
        """Return a client for the _active_ vault service.

        This may not be the Vault service running on this unit.
        """
        for address in chain((self._api_address,), self._get_peer_relation_node_api_addresses()):
            try:
                vault = VaultClient(
                    address, ca_cert_path=self.tls.get_tls_file_path_in_charm(File.CA)
                )
            except VaultCertsError as e:
                logger.warning("Failed to get Vault client: %s", e)
                continue
            if vault.is_active():
                if not vault.is_api_available():
                    return None
                if not self._authenticate_vault_client(vault):
                    return None
                return vault
        return None

    def _authenticate_vault_client(self, vault: VaultClient) -> bool:
        """Authenticate the Vault client.

        Returns:
            bool: Whether the Vault client authentication was successful.
        """
        if not (approle := self._get_approle_auth_secret()):
            return False
        try:
            if not vault.authenticate(approle):
                return False
        except VaultAuthenticationError:
            logger.warning(
                "Vault rejected the charm's credentials. "
                "Removing stored credentials to prevent lockout."
            )
            self.juju_facade.remove_secret(label=VAULT_CHARM_APPROLE_SECRET_LABEL)
            return False
        return True

    @property
    def _juju_proxy_environment(self) -> dict[str, str]:
        """Extract proxy model environment variables.

        When any HTTP or HTTPS proxy is configured, `.svc.cluster.local` is
        always included in NO_PROXY so that internal Kubernetes pod-to-pod
        traffic (e.g. Vault raft cluster join requests using pod FQDNs) is
        never routed through a corporate proxy.
        """
        cluster_local_domain = ".svc.cluster.local"
        env = {}

        if http_proxy := get_env_var("JUJU_CHARM_HTTP_PROXY"):
            env["HTTP_PROXY"] = http_proxy
        if https_proxy := get_env_var("JUJU_CHARM_HTTPS_PROXY"):
            env["HTTPS_PROXY"] = https_proxy
        if no_proxy := get_env_var("JUJU_CHARM_NO_PROXY"):
            env["NO_PROXY"] = no_proxy

        if env.get("HTTP_PROXY") or env.get("HTTPS_PROXY"):
            no_proxy_value = env.get("NO_PROXY", "")
            no_proxy_entries = [e.strip() for e in no_proxy_value.split(",") if e.strip()]
            if cluster_local_domain not in no_proxy_entries:
                no_proxy_entries.append(cluster_local_domain)
            env["NO_PROXY"] = ",".join(no_proxy_entries)

        return env

    @property
    def _vault_layer(self) -> Layer:
        """Return the pebble layer to start Vault."""
        layer = Layer(
            {
                "summary": "vault layer",
                "description": "pebble config layer for vault",
                "services": {
                    "vault": {
                        "override": "replace",
                        "summary": "vault",
                        "command": f"vault server -config={VAULT_CONFIG_FILE_PATH}",
                        "startup": "enabled",
                        "environment": self._juju_proxy_environment,
                    }
                },
            }
        )

        # If we're using autounseal, provide the token to the external vault
        # service (the autounsealer) as an environment variable
        if token := self._get_vault_autounseal_token():
            layer.services["vault"].environment["VAULT_TOKEN"] = token
        return layer

    def _set_peer_relation_node_api_address(self) -> None:
        """Set the unit address, and the leader address if leader, in the peer relation."""
        assert self._api_address
        self.juju_facade.set_unit_relation_data(
            data={"node_api_address": self._api_address},
            name=PEER_RELATION_NAME,
        )
        if self.juju_facade.is_leader:
            self.juju_facade.set_app_relation_data(
                data={LEADER_NODE_API_ADDRESS_KEY: self._api_address},
                name=PEER_RELATION_NAME,
            )

    def _get_leader_node_api_address(self) -> str | None:
        """Return the address shared by the leader unit in the peer relation."""
        return self.juju_facade.get_app_relation_data(name=PEER_RELATION_NAME).get(
            LEADER_NODE_API_ADDRESS_KEY
        )

    def _autounseal_details_pending(self) -> bool:
        """Return whether the auto-unseal relation exists but its details aren't available yet."""
        return (
            self.juju_facade.relation_exists(AUTOUNSEAL_REQUIRES_RELATION_NAME)
            and self.vault_autounseal_requires.get_details() is None
        )

    def _get_raft_peer_api_addresses(self) -> list[str]:
        """Return the addresses this unit can use to join the raft cluster.

        The leader's address is always included because the cluster is initialized on the
        leader, even if its unit address isn't shared in the peer relation yet.
        """
        addresses = set(self._get_peer_relation_node_api_addresses())
        if leader_address := self._get_leader_node_api_address():
            addresses.add(leader_address)
        addresses.discard(self._api_address)
        return sorted(addresses)

    def _get_peer_relation_node_api_addresses(self) -> Generator[str, Any, Any]:
        """Return a list of unit addresses that should be a part of the raft cluster."""
        peer_relation_data = self.juju_facade.get_remote_units_relation_data(
            name=PEER_RELATION_NAME,
        )
        for databag in peer_relation_data:
            if "node_api_address" in databag:
                yield databag["node_api_address"]

    @property
    def _node_id(self) -> str:
        """Return the node id for vault.

        Example of node id: "vault-k8s-0"
        """
        return f"{self.model.name}-{self.unit.name}"

    @property
    def _api_address(self) -> str:
        """Return the FQDN with the https schema and vault port.

        Example: "https://vault-k8s-1.vault-k8s-endpoints.test.svc.cluster.local:8200"
        """
        return f"https://{socket.getfqdn()}:{self.VAULT_PORT}"

    @property
    def _cluster_address(self) -> str:
        """Return the FQDN with the https schema and vault cluster port.

        Example: "https://vault-k8s-1.vault-k8s-endpoints.test.svc.cluster.local:8201"
        """
        return f"https://{socket.getfqdn()}:{self.VAULT_CLUSTER_PORT}"

    @property
    def _bind_address(self) -> str | None:
        """Fetch the bind address from peer relation and returns it.

        Returns:
            str: Bind address
        """
        return self.juju_facade.get_bind_address(PEER_RELATION_NAME)

    @property
    def _ingress_address(self) -> str | None:
        """Fetch the ingress address from peer relation and returns it.

        Returns:
            str: Ingress address
        """
        return self.juju_facade.get_ingress_address(PEER_RELATION_NAME)

    @property
    def _uses_tls_access_relation(self) -> bool:
        """Return whether TLS certificates come from the access relation instead of a self-signed CA."""
        return self.juju_facade.relation_exists(TLS_CERTIFICATE_ACCESS_RELATION_NAME)


if __name__ == "__main__":  # pragma: no cover
    main(VaultCharm)
