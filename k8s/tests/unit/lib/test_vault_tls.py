#!/usr/bin/env python3
# Copyright 2024 Canonical Ltd.
# See LICENSE file for licensing details.

import json
import os
import tempfile
from datetime import timedelta
from unittest.mock import MagicMock, Mock, patch

import ops.testing as testing
import pytest
from charmlibs.interfaces.tls_certificates import (
    Certificate,
    CertificateRequestAttributes,
    ProviderCertificate,
    generate_ca,
    generate_certificate,
    generate_csr,
    generate_private_key,
)
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from ops.model import ActiveStatus, WaitingStatus
from ops.pebble import ConnectionError as PebbleConnectionError
from vault.vault_managers import CA_CERTIFICATE_JUJU_SECRET_LABEL

from charm import VAULT_CHARM_APPROLE_SECRET_LABEL, VaultCharm

TLS_CERTIFICATES_LIB_PATH_V3 = "charms.tls_certificates_interface.v3.tls_certificates"
TLS_CERTIFICATES_LIB_PATH_V4 = "charmlibs.interfaces.tls_certificates"
CERTIFICATE_TRANSFER_LIB_PATH = "charmlibs.interfaces.certificate_transfer"
VAULT_MANAGERS_PATH = "vault.vault_managers"
VAULT_CA_SUBJECT = "Vault self signed CA"


def _generate_intermediate_chain():
    """Return a root CA, an intermediate CA it signed, and a leaf cert + key from the intermediate."""
    root_key = generate_private_key()
    root_ca = generate_ca(common_name="root", private_key=root_key, validity=timedelta(days=365))
    intermediate_key = generate_private_key()
    intermediate_ca = generate_certificate(
        csr=generate_csr(private_key=intermediate_key, common_name="intermediate"),
        ca=root_ca,
        ca_private_key=root_key,
        validity=timedelta(days=365),
        is_ca=True,
    )
    leaf_key = generate_private_key()
    leaf = generate_certificate(
        csr=generate_csr(private_key=leaf_key, common_name="my.domain"),
        ca=intermediate_ca,
        ca_private_key=intermediate_key,
        validity=timedelta(days=365),
    )
    parsed_leaf = x509.load_pem_x509_certificate(str(leaf).encode())
    parsed_intermediate = x509.load_pem_x509_certificate(str(intermediate_ca).encode())
    builder = (
        x509.CertificateBuilder()
        .subject_name(parsed_leaf.subject)
        .issuer_name(parsed_intermediate.subject)
        .public_key(parsed_leaf.public_key())
        .serial_number(parsed_leaf.serial_number)
        .not_valid_before(parsed_leaf.not_valid_before_utc)
        .not_valid_after(parsed_leaf.not_valid_after_utc)
    )
    for extension in parsed_leaf.extensions:
        builder = builder.add_extension(extension.value, critical=extension.critical)
    signing_key = serialization.load_pem_private_key(str(intermediate_key).encode(), password=None)
    assert isinstance(signing_key, rsa.RSAPrivateKey)
    leaf = Certificate.from_string(
        builder.sign(signing_key, hashes.SHA256())
        .public_bytes(serialization.Encoding.PEM)
        .decode()
    )
    return root_ca, intermediate_ca, leaf, leaf_key


class TestCharmTLS:
    patcher_get_assigned_certificate = patch(
        f"{TLS_CERTIFICATES_LIB_PATH_V4}.TLSCertificatesRequiresV4.get_assigned_certificate"
    )
    patcher_socket_get_fqdn = patch("socket.getfqdn")
    patcher_lightkube_client = patch("lightkube.core.client.GenericSyncClient")

    # Mock KubernetesComputeResourcesPatch using the library's recommended approach
    patcher_k8s_resources = patch.multiple(
        "charms.observability_libs.v0.kubernetes_compute_resources_patch.KubernetesComputeResourcesPatch",
        _namespace="test-namespace",
        is_ready=lambda *a, **kw: True,
        get_status=lambda _: ActiveStatus(),
    )

    @pytest.fixture(autouse=True)
    def setup(self):
        self.fqdn = "my-fqdn"
        self.mock_get_assigned_certificate = TestCharmTLS.patcher_get_assigned_certificate.start()
        self.mock_get_fqdn = TestCharmTLS.patcher_socket_get_fqdn.start()
        self.mock_lightkube_client = TestCharmTLS.patcher_lightkube_client.start()
        self.mock_k8s_resources = TestCharmTLS.patcher_k8s_resources.start()
        self.mock_get_fqdn.return_value = self.fqdn

        yield

        # Cleanup: Stop all patchers
        TestCharmTLS.patcher_get_assigned_certificate.stop()
        TestCharmTLS.patcher_socket_get_fqdn.stop()
        TestCharmTLS.patcher_lightkube_client.stop()
        TestCharmTLS.patcher_k8s_resources.stop()

    @pytest.fixture(autouse=True)
    def context(self):
        self.ctx = testing.Context(
            charm_type=VaultCharm,
        )

    def test_given_not_leader_and_ca_not_set_when_evaluate_status_then_status_is_waiting(self):
        peer_relation = testing.PeerRelation(
            endpoint="vault-peers",
            interface="vault-peer",
            local_unit_data={"node_api_address": "http://5.2.1.9:8200"},
            local_app_data={"leader_node_api_address": "https://1.2.3.9:8200"},
        )
        vault_container = testing.Container(
            name="vault",
            can_connect=True,
        )
        state_in = testing.State(
            containers=[vault_container],
            leader=False,
            relations=[peer_relation],
        )

        state_out = self.ctx.run(self.ctx.on.collect_unit_status(), state_in)

        assert state_out.unit_status == WaitingStatus(
            "Waiting for CA certificate to be accessible in the charm"
        )

    @patch("vault.vault_client.VaultClient.enable_audit_device", new=Mock)
    @patch("vault.vault_client.VaultClient.is_active", new=Mock)
    @patch("vault.vault_client.VaultClient.is_seal_type_transit", new=Mock(return_value=False))
    @patch("vault.vault_client.VaultClient.is_sealed", new=Mock)
    @patch("vault.vault_client.VaultClient.is_initialized", new=Mock)
    @patch("vault.vault_client.VaultClient.is_api_available", new=Mock)
    @patch("vault.vault_client.VaultClient.is_raft_cluster_healthy", new=Mock)
    def test_given_unit_is_leader_and_ca_certificate_not_generated_when_configure_then_ca_certificate_is_generated(
        self,
    ):
        with tempfile.TemporaryDirectory() as temp_dir:
            peer_relation = testing.PeerRelation(
                endpoint="vault-peers",
                interface="vault-peer",
                local_unit_data={"node_api_address": "http://1.2.3.4"},
            )
            certs_mount = testing.Mount(
                location="/vault/certs",
                source=temp_dir,
            )
            config_mount = testing.Mount(
                location="/vault/config",
                source=temp_dir,
            )
            vault_container = testing.Container(
                name="vault",
                can_connect=True,
                mounts={
                    "certs": certs_mount,
                    "config": config_mount,
                },
            )
            certs_storage = testing.Storage(
                name="certs",
            )
            config_storage = testing.Storage(
                name="config",
            )
            state_in = testing.State(
                containers=[vault_container],
                storages=[certs_storage, config_storage],
                leader=True,
                relations=[peer_relation],
            )

            state_out = self.ctx.run(self.ctx.on.update_status(), state_in)

            # Assert the secret is created
            secret_content = state_out.get_secret(
                label=CA_CERTIFICATE_JUJU_SECRET_LABEL
            ).tracked_content
            assert secret_content["privatekey"].startswith("-----BEGIN RSA PRIVATE KEY-----")
            assert secret_content["certificate"].startswith("-----BEGIN CERTIFICATE-----")

            # Assert the files are written to the correct location
            ca_cert_path = temp_dir + "/ca.pem"
            cert_path = temp_dir + "/cert.pem"
            private_key_path = temp_dir + "/key.pem"
            assert os.path.exists(ca_cert_path)
            assert os.path.exists(cert_path)
            assert os.path.exists(private_key_path)
            assert open(ca_cert_path).read().startswith("-----BEGIN CERTIFICATE-----")
            assert open(cert_path).read().startswith("-----BEGIN CERTIFICATE-----")
            assert open(private_key_path).read().startswith("-----BEGIN RSA PRIVATE KEY-----")

    @patch("vault.vault_client.VaultClient.enable_audit_device", new=Mock)
    @patch("vault.vault_client.VaultClient.is_active", new=Mock)
    @patch("vault.vault_client.VaultClient.is_seal_type_transit", new=Mock(return_value=False))
    @patch("vault.vault_client.VaultClient.is_sealed", new=Mock)
    @patch("vault.vault_client.VaultClient.is_initialized", new=Mock)
    @patch("vault.vault_client.VaultClient.is_api_available", new=Mock)
    @patch("vault.vault_client.VaultClient.is_raft_cluster_healthy", new=Mock)
    def test_given_certificate_access_relation_when_relation_changed_then_new_request_is_created(
        self,
    ):
        self.mock_get_assigned_certificate.return_value = None, None
        ingress_address = "1.2.3.4"
        with tempfile.TemporaryDirectory() as temp_dir:
            certificates_relation = testing.Relation(
                endpoint="tls-certificates-access",
                interface="tls-certificates",
                remote_app_name="some-tls-provider",
            )
            peer_relation = testing.PeerRelation(
                endpoint="vault-peers",
                interface="vault-peer",
                local_unit_data={"node_api_address": "http://1.2.3.4"},
            )
            certs_mount = testing.Mount(
                location="/vault/certs",
                source=temp_dir,
            )
            config_mount = testing.Mount(
                location="/vault/config",
                source=temp_dir,
            )
            vault_container = testing.Container(
                name="vault",
                can_connect=True,
                mounts={
                    "certs": certs_mount,
                    "config": config_mount,
                },
            )
            certs_storage = testing.Storage(
                name="certs",
            )
            config_storage = testing.Storage(
                name="config",
            )
            state_in = testing.State(
                containers=[vault_container],
                relations=[certificates_relation, peer_relation],
                storages=[certs_storage, config_storage],
                leader=True,
                networks={
                    testing.Network(
                        "vault-peers",
                        bind_addresses=[testing.BindAddress([testing.Address("192.0.2.1")])],
                        ingress_addresses=[ingress_address],
                    )
                },
            )

            self.ctx.run(self.ctx.on.relation_changed(certificates_relation), state_in)

            self.mock_get_assigned_certificate.assert_called_once_with(
                certificate_request=CertificateRequestAttributes(
                    common_name=ingress_address,
                    sans_dns=frozenset({self.fqdn}),
                    sans_ip=frozenset({ingress_address, "192.0.2.1"}),
                    sans_oid=frozenset(),
                    email_address=None,
                    organization=None,
                    organizational_unit=None,
                    country_name=None,
                    state_or_province_name=None,
                    locality_name=None,
                    is_ca=False,
                )
            )

    @patch("vault.vault_client.VaultClient.enable_audit_device", new=Mock)
    @patch("vault.vault_client.VaultClient.is_active", new=Mock)
    @patch("vault.vault_client.VaultClient.is_seal_type_transit", new=Mock(return_value=False))
    @patch("vault.vault_client.VaultClient.is_sealed", new=Mock)
    @patch("vault.vault_client.VaultClient.is_initialized", new=Mock)
    @patch("vault.vault_client.VaultClient.is_api_available", new=Mock)
    @patch("vault.vault_client.VaultClient.is_raft_cluster_healthy", new=Mock)
    def test_given_dual_stack_bind_and_ingress_addresses_when_relation_changed_then_all_ip_sans_are_included(
        self,
    ):
        self.mock_get_assigned_certificate.return_value = None, None
        ingress_address = "1.2.3.4"
        ipv6_ingress_address = "2001:db8::2"
        bind_ipv4 = "192.0.2.1"
        bind_ipv6 = "2001:db8::1"
        with tempfile.TemporaryDirectory() as temp_dir:
            certificates_relation = testing.Relation(
                endpoint="tls-certificates-access",
                interface="tls-certificates",
                remote_app_name="some-tls-provider",
            )
            peer_relation = testing.PeerRelation(
                endpoint="vault-peers",
                interface="vault-peer",
                local_unit_data={"node_api_address": "http://1.2.3.4"},
            )
            certs_mount = testing.Mount(
                location="/vault/certs",
                source=temp_dir,
            )
            config_mount = testing.Mount(
                location="/vault/config",
                source=temp_dir,
            )
            vault_container = testing.Container(
                name="vault",
                can_connect=True,
                mounts={
                    "certs": certs_mount,
                    "config": config_mount,
                },
            )
            certs_storage = testing.Storage(
                name="certs",
            )
            config_storage = testing.Storage(
                name="config",
            )
            state_in = testing.State(
                containers=[vault_container],
                relations=[certificates_relation, peer_relation],
                storages=[certs_storage, config_storage],
                leader=True,
                networks={
                    testing.Network(
                        "vault-peers",
                        bind_addresses=[
                            testing.BindAddress(
                                [testing.Address(bind_ipv4), testing.Address(bind_ipv6)]
                            )
                        ],
                        ingress_addresses=[ingress_address, ipv6_ingress_address],
                    )
                },
            )

            self.ctx.run(self.ctx.on.relation_changed(certificates_relation), state_in)

            self.mock_get_assigned_certificate.assert_called_once_with(
                certificate_request=CertificateRequestAttributes(
                    common_name=ingress_address,
                    sans_dns=frozenset({self.fqdn}),
                    sans_ip=frozenset(
                        {ingress_address, ipv6_ingress_address, bind_ipv4, bind_ipv6}
                    ),
                    sans_oid=frozenset(),
                    email_address=None,
                    organization=None,
                    organizational_unit=None,
                    country_name=None,
                    state_or_province_name=None,
                    locality_name=None,
                    is_ca=False,
                )
            )

    @patch("vault.vault_client.VaultClient.enable_audit_device", new=Mock)
    @patch("vault.vault_client.VaultClient.is_active", new=Mock)
    @patch("vault.vault_client.VaultClient.is_seal_type_transit", new=Mock(return_value=False))
    @patch("vault.vault_client.VaultClient.is_sealed", new=Mock)
    @patch("vault.vault_client.VaultClient.is_initialized", new=Mock)
    @patch("vault.vault_client.VaultClient.is_api_available", new=Mock)
    @patch("vault.vault_client.VaultClient.is_raft_cluster_healthy", new=Mock)
    def test_given_certificate_access_relation_and_config_values_when_relation_changed_then_new_request_is_created_with_config_values(  # noqa: E501
        self,
    ):
        self.mock_get_assigned_certificate.return_value = None, None
        ingress_address = "1.2.3.4"
        with tempfile.TemporaryDirectory() as temp_dir:
            certificates_relation = testing.Relation(
                endpoint="tls-certificates-access",
                interface="tls-certificates",
                remote_app_name="some-tls-provider",
            )
            peer_relation = testing.PeerRelation(
                endpoint="vault-peers",
                interface="vault-peer",
                local_unit_data={"node_api_address": "http://1.2.3.4"},
            )
            certs_mount = testing.Mount(
                location="/vault/certs",
                source=temp_dir,
            )
            config_mount = testing.Mount(
                location="/vault/config",
                source=temp_dir,
            )
            vault_container = testing.Container(
                name="vault",
                can_connect=True,
                mounts={
                    "certs": certs_mount,
                    "config": config_mount,
                },
            )
            certs_storage = testing.Storage(
                name="certs",
            )
            config_storage = testing.Storage(
                name="config",
            )
            state_in = testing.State(
                containers=[vault_container],
                relations=[certificates_relation, peer_relation],
                storages=[certs_storage, config_storage],
                leader=True,
                networks={
                    testing.Network(
                        "vault-peers",
                        bind_addresses=[testing.BindAddress([testing.Address("192.0.2.1")])],
                        ingress_addresses=[ingress_address],
                    )
                },
                config={
                    "access_sans_dns": "mydomain.com,mydomain.org",
                    "access_country_name": "US",
                    "access_state_or_province_name": "California",
                    "access_locality_name": "San Francisco",
                    "access_organization": "My Organization",
                    "access_organizational_unit": "My Organizational Unit",
                    "access_email_address": "my@email.com",
                },
            )

            self.ctx.run(self.ctx.on.relation_changed(certificates_relation), state_in)

            self.mock_get_assigned_certificate.assert_called_once_with(
                certificate_request=CertificateRequestAttributes(
                    common_name=ingress_address,
                    sans_dns=frozenset({self.fqdn, "mydomain.com", "mydomain.org"}),
                    sans_ip=frozenset({ingress_address, "192.0.2.1"}),
                    sans_oid=frozenset(),
                    email_address="my@email.com",
                    organization="My Organization",
                    organizational_unit="My Organizational Unit",
                    country_name="US",
                    state_or_province_name="California",
                    locality_name="San Francisco",
                    is_ca=False,
                )
            )

    @patch("vault.vault_client.VaultClient.enable_audit_device", new=Mock)
    @patch("vault.vault_client.VaultClient.is_active", new=Mock)
    @patch("vault.vault_client.VaultClient.is_seal_type_transit", new=Mock(return_value=False))
    @patch("vault.vault_client.VaultClient.is_sealed", new=Mock)
    @patch("vault.vault_client.VaultClient.is_initialized", new=Mock)
    @patch("vault.vault_client.VaultClient.is_api_available", new=Mock)
    @patch("vault.vault_client.VaultClient.is_raft_cluster_healthy", new=Mock)
    def test_given_certificate_access_relation_when_cert_available_then_new_cert_saved(
        self,
    ):
        with tempfile.TemporaryDirectory() as temp_dir:
            peer_relation = testing.PeerRelation(
                endpoint="vault-peers",
                interface="vault-peer",
                local_unit_data={"node_api_address": "http://1.2.3.4"},
            )
            certificates_relation = testing.Relation(
                endpoint="tls-certificates-access",
                interface="tls-certificates",
                remote_app_name="some-tls-provider",
            )
            private_key = generate_private_key()
            ca_private_key = generate_private_key()
            ca_certificate = generate_ca(
                common_name="ca",
                private_key=ca_private_key,
                validity=timedelta(days=365),
            )
            csr = generate_csr(
                private_key=private_key,
                common_name="my.domain",
            )
            certificate = generate_certificate(
                csr=csr,
                ca=ca_certificate,
                ca_private_key=ca_private_key,
                validity=timedelta(days=365),
            )
            provider_certificate = ProviderCertificate(
                certificate_signing_request=csr,
                relation_id=certificates_relation.id,
                certificate=certificate,
                ca=ca_certificate,
                chain=[ca_certificate],
                revoked=False,
            )
            self.mock_get_assigned_certificate.return_value = provider_certificate, private_key
            certs_mount = testing.Mount(
                location="/vault/certs",
                source=temp_dir,
            )
            config_mount = testing.Mount(
                location="/vault/config",
                source=temp_dir,
            )
            vault_container = testing.Container(
                name="vault",
                can_connect=True,
                mounts={
                    "certs": certs_mount,
                    "config": config_mount,
                },
            )
            certs_storage = testing.Storage(
                name="certs",
            )
            config_storage = testing.Storage(
                name="config",
            )
            state_in = testing.State(
                containers=[vault_container],
                storages=[certs_storage, config_storage],
                leader=True,
                relations=[peer_relation, certificates_relation],
            )

            self.ctx.run(self.ctx.on.relation_changed(certificates_relation), state_in)

            # Assert the file is created
            ca_cert_path = temp_dir + "/ca.pem"
            cert_path = temp_dir + "/cert.pem"
            assert os.path.exists(ca_cert_path)
            assert os.path.exists(cert_path)
            assert open(ca_cert_path).read() == str(ca_certificate)
            assert open(cert_path).read() == str(certificate)

    def _tls_access_state(
        self, temp_dir: str, receive_ca_relation: testing.Relation | None = None
    ) -> tuple[testing.State, testing.Relation]:
        access_relation = testing.Relation(
            endpoint="tls-certificates-access",
            interface="tls-certificates",
            remote_app_name="intermediate-ca",
        )
        mounts = {
            "certs": testing.Mount(location="/vault/certs", source=temp_dir),
            "config": testing.Mount(location="/vault/config", source=temp_dir),
        }
        relations = [
            testing.PeerRelation(
                endpoint="vault-peers",
                interface="vault-peer",
                local_unit_data={"node_api_address": "http://1.2.3.4"},
            ),
            access_relation,
        ]
        if receive_ca_relation:
            relations.append(receive_ca_relation)
        state = testing.State(
            containers=[testing.Container(name="vault", can_connect=True, mounts=mounts)],
            storages=[testing.Storage(name="certs"), testing.Storage(name="config")],
            leader=True,
            relations=relations,
        )
        return state, access_relation

    @pytest.mark.parametrize("received_ca", ["missing", "unrelated", "matching", "removed"])
    def test_given_intermediate_access_certificate_when_configured_then_chain_and_trust_are_separate(
        self,
        received_ca: str,
    ):
        root_ca, intermediate_ca, leaf, leaf_key = _generate_intermediate_chain()
        trusted_ca = (
            root_ca
            if received_ca == "matching"
            else generate_ca(
                common_name="root",
                private_key=generate_private_key(),
                validity=timedelta(days=365),
            )
        )
        receive_ca_relation = None
        if received_ca not in {"missing", "removed"}:
            receive_ca_relation = testing.Relation(
                endpoint="receive-ca-cert",
                interface="certificate_transfer",
                remote_app_name="root-ca",
                remote_app_data={"certificates": json.dumps([str(trusted_ca)]), "version": "1"},
            )
        with tempfile.TemporaryDirectory() as temp_dir:
            if received_ca == "removed":
                with open(temp_dir + "/ca.pem", "w") as ca_file:
                    ca_file.write(str(root_ca))
            state_in, access_relation = self._tls_access_state(temp_dir, receive_ca_relation)
            self.mock_get_assigned_certificate.return_value = (
                ProviderCertificate(
                    certificate_signing_request=generate_csr(
                        private_key=leaf_key, common_name="my.domain"
                    ),
                    relation_id=access_relation.id,
                    certificate=leaf,
                    ca=intermediate_ca,
                    chain=[leaf, intermediate_ca, root_ca],
                    revoked=False,
                ),
                leaf_key,
            )

            with self.ctx(
                self.ctx.on.relation_changed(receive_ca_relation or access_relation), state_in
            ) as manager:
                manager.run()
                assert manager.charm.tls.access_certificate_requires_trusted_ca() == (
                    received_ca != "matching"
                )

            with open(temp_dir + "/cert.pem") as cert_file:
                assert cert_file.read() == f"{leaf}\n{intermediate_ca}"
            if receive_ca_relation:
                with open(temp_dir + "/ca.pem") as ca_file:
                    assert ca_file.read() == str(trusted_ca)
            elif received_ca == "removed":
                with open(temp_dir + "/ca.pem") as ca_file:
                    assert ca_file.read() == ""
            else:
                assert not os.path.exists(temp_dir + "/ca.pem")

    @pytest.mark.parametrize("ca_content", ["intermediate", "invalid"])
    def test_given_no_trusted_root_when_checking_access_certificate_then_ca_required(
        self, ca_content: str
    ):
        _, intermediate_ca, leaf, _ = _generate_intermediate_chain()
        with tempfile.TemporaryDirectory() as temp_dir:
            with open(temp_dir + "/ca.pem", "w") as ca_file:
                ca_file.write(str(intermediate_ca) if ca_content == "intermediate" else "invalid")
            with open(temp_dir + "/cert.pem", "w") as cert_file:
                cert_file.write(f"{leaf}\n{intermediate_ca}")
            state_in, _ = self._tls_access_state(temp_dir)

            with self.ctx(self.ctx.on.update_status(), state_in) as manager:
                assert manager.charm.tls.access_certificate_requires_trusted_ca()

    def test_given_matching_root_ca_when_checking_access_certificate_then_no_ca_required(self):
        root_ca, intermediate_ca, leaf, _ = _generate_intermediate_chain()
        with tempfile.TemporaryDirectory() as temp_dir:
            with open(temp_dir + "/ca.pem", "w") as ca_file:
                ca_file.write(str(root_ca))
            with open(temp_dir + "/cert.pem", "w") as cert_file:
                cert_file.write(f"{leaf}\n{intermediate_ca}")
            state_in, _ = self._tls_access_state(temp_dir)

            with self.ctx(self.ctx.on.update_status(), state_in) as manager:
                assert not manager.charm.tls.access_certificate_requires_trusted_ca()

    @patch("vault.vault_client.VaultClient.enable_audit_device", new=Mock)
    @patch("vault.vault_client.VaultClient.is_active", new=Mock)
    @patch("vault.vault_client.VaultClient.is_seal_type_transit", new=Mock(return_value=False))
    @patch("vault.vault_client.VaultClient.is_sealed", new=Mock)
    @patch("vault.vault_client.VaultClient.is_initialized", new=Mock)
    @patch("vault.vault_client.VaultClient.is_api_available", new=Mock)
    @patch("vault.vault_client.VaultClient.is_raft_cluster_healthy", new=Mock)
    @patch(f"{VAULT_MANAGERS_PATH}.generate_certificate")
    def test_given_certificate_access_relation_when_relation_left_then_previous_state_restored(
        self, patch_generate_certificate: MagicMock
    ):
        private_key = generate_private_key()
        ca_private_key = generate_private_key()
        ca_certificate = generate_ca(
            common_name="ca",
            private_key=ca_private_key,
            validity=timedelta(days=365),
        )
        csr = generate_csr(
            private_key=private_key,
            common_name="my.domain",
        )
        certificate = generate_certificate(
            csr=csr,
            ca=ca_certificate,
            ca_private_key=ca_private_key,
            validity=timedelta(days=365),
        )
        patch_generate_certificate.return_value = certificate
        with tempfile.TemporaryDirectory() as temp_dir:
            peer_relation = testing.PeerRelation(
                endpoint="vault-peers",
                interface="vault-peer",
                local_unit_data={"node_api_address": "http://1.2.3.4"},
            )
            certificates_relation = testing.Relation(
                endpoint="tls-certificates-access",
                interface="tls-certificates",
                remote_app_name="some-tls-provider",
            )
            certs_mount = testing.Mount(
                location="/vault/certs",
                source=temp_dir,
            )
            config_mount = testing.Mount(
                location="/vault/config",
                source=temp_dir,
            )
            vault_container = testing.Container(
                name="vault",
                can_connect=True,
                mounts={
                    "certs": certs_mount,
                    "config": config_mount,
                },
            )
            certs_storage = testing.Storage(
                name="certs",
            )
            config_storage = testing.Storage(
                name="config",
            )
            state_in = testing.State(
                containers=[vault_container],
                storages=[certs_storage, config_storage],
                leader=True,
                relations=[peer_relation, certificates_relation],
            )

            self.ctx.run(self.ctx.on.relation_broken(certificates_relation), state_in)

            # Assert the file is created
            ca_cert_path = temp_dir + "/cert.pem"
            assert os.path.exists(ca_cert_path)
            assert open(ca_cert_path).read() == str(certificate)

    @patch(f"{VAULT_MANAGERS_PATH}.generate_certificate")
    def test_given_certs_storage_not_available_when_certificate_access_relation_broken_then_self_signed_certificates_not_configured(
        self, patch_generate_certificate: MagicMock
    ):
        peer_relation = testing.PeerRelation(
            endpoint="vault-peers",
            interface="vault-peer",
            local_unit_data={"node_api_address": "http://1.2.3.4"},
        )
        certificates_relation = testing.Relation(
            endpoint="tls-certificates-access",
            interface="tls-certificates",
            remote_app_name="some-tls-provider",
        )
        state_in = testing.State(
            containers=[testing.Container(name="vault", can_connect=True)],
            leader=True,
            relations=[peer_relation, certificates_relation],
        )

        self.ctx.run(self.ctx.on.relation_broken(certificates_relation), state_in)

        patch_generate_certificate.assert_not_called()

    @patch("vault.vault_client.VaultClient.enable_audit_device", new=Mock)
    @patch("vault.vault_client.VaultClient.is_active", new=Mock)
    @patch("vault.vault_client.VaultClient.is_seal_type_transit", new=Mock(return_value=False))
    @patch("vault.vault_client.VaultClient.is_sealed", new=Mock)
    @patch("vault.vault_client.VaultClient.is_initialized", new=Mock)
    @patch("vault.vault_client.VaultClient.is_api_available", new=Mock)
    @patch("vault.vault_client.VaultClient.is_raft_cluster_healthy", new=Mock)
    def test_given_self_signed_certificates_already_created_when_update_status_then_new_certificates_are_not_generated(
        self,
    ):
        with tempfile.TemporaryDirectory() as temp_dir:
            ingress_address = "1.2.3.4"
            peer_relation = testing.PeerRelation(
                endpoint="vault-peers",
                interface="vault-peer",
                local_unit_data={"node_api_address": f"http://{ingress_address}"},
            )
            certs_mount = testing.Mount(
                location="/vault/certs",
                source=temp_dir,
            )
            config_mount = testing.Mount(
                location="/vault/config",
                source=temp_dir,
            )
            vault_container = testing.Container(
                name="vault",
                can_connect=True,
                mounts={
                    "certs": certs_mount,
                    "config": config_mount,
                },
            )
            certs_storage = testing.Storage(
                name="certs",
            )
            config_storage = testing.Storage(
                name="config",
            )
            private_key = generate_private_key()
            ca_private_key = generate_private_key()
            ca_certificate = generate_ca(
                common_name=VAULT_CA_SUBJECT,
                private_key=ca_private_key,
                validity=timedelta(days=365),
            )
            csr = generate_csr(
                private_key=private_key,
                common_name=ingress_address,
                sans_dns=frozenset([self.fqdn]),
                sans_ip=frozenset([ingress_address, "192.0.2.1"]),
            )
            certificate = generate_certificate(
                csr=csr,
                ca=ca_certificate,
                ca_private_key=ca_private_key,
                validity=timedelta(days=365),
            )
            ca_certificate_secret = testing.Secret(
                label=CA_CERTIFICATE_JUJU_SECRET_LABEL,
                tracked_content={
                    "privatekey": str(ca_private_key),
                    "certificate": str(ca_certificate),
                },
                owner="app",
            )
            state_in = testing.State(
                containers=[vault_container],
                storages=[certs_storage, config_storage],
                secrets=[ca_certificate_secret],
                leader=True,
                relations=[peer_relation],
                networks={
                    testing.Network(
                        "vault-peers",
                        bind_addresses=[testing.BindAddress([testing.Address("192.0.2.1")])],
                        ingress_addresses=[ingress_address],
                    )
                },
            )
            with open(temp_dir + "/ca.pem", "w") as f:
                f.write(str(ca_certificate))

            with open(temp_dir + "/cert.pem", "w") as f:
                f.write(str(certificate))

            self.ctx.run(self.ctx.on.update_status(), state_in)

            with open(temp_dir + "/ca.pem", "r") as f:
                assert f.read() == str(ca_certificate)
            with open(temp_dir + "/cert.pem", "r") as f:
                assert f.read() == str(certificate)
            modification_time_cert_pem = os.stat(temp_dir + "/cert.pem").st_mtime
            modification_time_ca_pem = os.stat(temp_dir + "/ca.pem").st_mtime
            assert os.stat(temp_dir + "/cert.pem").st_mtime == modification_time_cert_pem
            assert os.stat(temp_dir + "/ca.pem").st_mtime == modification_time_ca_pem

    @patch("vault.vault_client.VaultClient.enable_audit_device", new=Mock)
    @patch("vault.vault_client.VaultClient.is_active", new=Mock)
    @patch("vault.vault_client.VaultClient.is_seal_type_transit", new=Mock(return_value=False))
    @patch("vault.vault_client.VaultClient.is_sealed", new=Mock)
    @patch("vault.vault_client.VaultClient.is_initialized", new=Mock)
    @patch("vault.vault_client.VaultClient.is_api_available", new=Mock)
    @patch("vault.vault_client.VaultClient.is_raft_cluster_healthy", new=Mock)
    def test_given_self_signed_certificate_with_different_sans_when_update_status_then_certificate_is_regenerated(
        self,
    ):
        with tempfile.TemporaryDirectory() as temp_dir:
            peer_relation = testing.PeerRelation(
                endpoint="vault-peers",
                interface="vault-peer",
                local_unit_data={"node_api_address": "http://1.2.3.4"},
            )
            certs_mount = testing.Mount(
                location="/vault/certs",
                source=temp_dir,
            )
            config_mount = testing.Mount(
                location="/vault/config",
                source=temp_dir,
            )
            vault_container = testing.Container(
                name="vault",
                can_connect=True,
                mounts={
                    "certs": certs_mount,
                    "config": config_mount,
                },
            )
            certs_storage = testing.Storage(
                name="certs",
            )
            config_storage = testing.Storage(
                name="config",
            )
            private_key = generate_private_key()
            ca_private_key = generate_private_key()
            ca_certificate = generate_ca(
                common_name=VAULT_CA_SUBJECT,
                private_key=ca_private_key,
                validity=timedelta(days=365),
            )
            old_csr = generate_csr(
                private_key=private_key,
                common_name="1.2.3.4",
                sans_dns=frozenset([self.fqdn]),
                sans_ip=frozenset(["1.2.3.4"]),
            )
            old_certificate = generate_certificate(
                csr=old_csr,
                ca=ca_certificate,
                ca_private_key=ca_private_key,
                validity=timedelta(days=365),
            )
            ca_certificate_secret = testing.Secret(
                label=CA_CERTIFICATE_JUJU_SECRET_LABEL,
                tracked_content={
                    "privatekey": str(ca_private_key),
                    "certificate": str(ca_certificate),
                },
                owner="app",
            )
            new_ingress_address = "5.6.7.8"
            state_in = testing.State(
                containers=[vault_container],
                storages=[certs_storage, config_storage],
                secrets=[ca_certificate_secret],
                leader=True,
                relations=[peer_relation],
                networks={
                    testing.Network(
                        "vault-peers",
                        bind_addresses=[testing.BindAddress([testing.Address("192.0.2.1")])],
                        ingress_addresses=[new_ingress_address],
                    )
                },
            )
            with open(temp_dir + "/ca.pem", "w") as f:
                f.write(str(ca_certificate))
            with open(temp_dir + "/cert.pem", "w") as f:
                f.write(str(old_certificate))

            self.ctx.run(self.ctx.on.update_status(), state_in)

            with open(temp_dir + "/ca.pem", "r") as f:
                assert f.read() == str(ca_certificate)

            with open(temp_dir + "/cert.pem", "r") as f:
                new_cert_content = f.read()
                assert new_cert_content != str(old_certificate)

                new_certificate = Certificate.from_string(new_cert_content)
                assert new_certificate.sans_ip is not None
                assert new_ingress_address in new_certificate.sans_ip

    @patch("vault.vault_client.VaultClient.enable_audit_device", new=Mock)
    @patch("vault.vault_client.VaultClient.is_active", new=Mock)
    @patch("vault.vault_client.VaultClient.is_seal_type_transit", new=Mock(return_value=False))
    @patch("vault.vault_client.VaultClient.is_sealed", new=Mock)
    @patch("vault.vault_client.VaultClient.is_initialized", new=Mock)
    @patch("vault.vault_client.VaultClient.is_api_available", new=Mock)
    @patch("vault.vault_client.VaultClient.is_raft_cluster_healthy", new=Mock)
    @patch(f"{VAULT_MANAGERS_PATH}.generate_ca")
    @patch(f"{VAULT_MANAGERS_PATH}.generate_certificate")
    @patch(f"{VAULT_MANAGERS_PATH}.TLSManager.pull_tls_file_from_workload")
    def test_given_tls_relation_removed_when_configure_self_signed_certificates_then_certs_are_overwritten(
        self,
        patch_pull_tls_file_from_workload: MagicMock,
        patch_generate_certificate: MagicMock,
        patch_generate_ca: MagicMock,
    ):
        patch_pull_tls_file_from_workload.return_value = ""
        self_signed_private_key = generate_private_key()
        self_signed_ca_private_key = generate_private_key()
        self_signed_ca_certificate = generate_ca(
            common_name=VAULT_CA_SUBJECT,
            private_key=self_signed_ca_private_key,
            validity=timedelta(days=365),
        )
        self_signed_csr = generate_csr(
            private_key=self_signed_private_key,
            common_name="my.domain",
        )
        self_signed_certificate = generate_certificate(
            csr=self_signed_csr,
            ca=self_signed_ca_certificate,
            ca_private_key=self_signed_ca_private_key,
            validity=timedelta(days=365),
        )
        patch_generate_ca.return_value = self_signed_ca_certificate
        patch_generate_certificate.return_value = self_signed_certificate

        with tempfile.TemporaryDirectory() as temp_dir:
            peer_relation = testing.PeerRelation(
                endpoint="vault-peers",
                interface="vault-peer",
                local_unit_data={"node_api_address": "http://1.2.3.4"},
            )
            certs_mount = testing.Mount(
                location="/vault/certs",
                source=temp_dir,
            )
            config_mount = testing.Mount(
                location="/vault/config",
                source=temp_dir,
            )
            vault_container = testing.Container(
                name="vault",
                can_connect=True,
                mounts={
                    "certs": certs_mount,
                    "config": config_mount,
                },
            )
            certs_storage = testing.Storage(
                name="certs",
            )
            config_storage = testing.Storage(
                name="config",
            )

            state_in = testing.State(
                containers=[vault_container],
                storages=[certs_storage, config_storage],
                secrets=[],
                leader=True,
                relations=[peer_relation],
            )
            tls_integration_private_key = generate_private_key()
            tls_integration_ca_private_key = generate_private_key()
            tls_integration_ca_certificate = generate_ca(
                common_name="tls integration ca",
                private_key=tls_integration_ca_private_key,
                validity=timedelta(days=365),
            )
            tls_integration_csr = generate_csr(
                private_key=tls_integration_private_key,
                common_name="my.domain",
            )
            tls_integration_certificate = generate_certificate(
                csr=tls_integration_csr,
                ca=tls_integration_ca_certificate,
                ca_private_key=tls_integration_ca_private_key,
                validity=timedelta(days=365),
            )
            with open(temp_dir + "/ca.pem", "w") as f:
                f.write(str(tls_integration_ca_certificate))
            with open(temp_dir + "/cert.pem", "w") as f:
                f.write(str(tls_integration_certificate))

            self.ctx.run(self.ctx.on.update_status(), state_in)

            with open(temp_dir + "/ca.pem", "r") as f:
                assert f.read() == str(self_signed_ca_certificate)
            with open(temp_dir + "/cert.pem", "r") as f:
                assert f.read() == str(self_signed_certificate)

    @patch("vault.vault_client.VaultClient.enable_audit_device", new=Mock)
    @patch("vault.vault_client.VaultClient.is_active", new=Mock)
    @patch("vault.vault_client.VaultClient.is_sealed")
    @patch("vault.vault_client.VaultClient.is_active_or_standby", new=Mock)
    @patch("vault.vault_client.VaultClient.authenticate", new=Mock)
    @patch("vault.vault_client.VaultClient.is_initialized", new=Mock)
    @patch("vault.vault_client.VaultClient.is_api_available")
    @patch("vault.vault_client.VaultClient.is_raft_cluster_healthy", new=Mock)
    @patch(f"{CERTIFICATE_TRANSFER_LIB_PATH}.CertificateTransferProvides.add_certificates")
    def test_given_ca_cert_exists_when_certificate_transfer_relation_joins_then_ca_cert_is_advertised(
        self, add_certificates: MagicMock, is_api_available: MagicMock, is_sealed: MagicMock
    ):
        is_api_available.return_value = True
        is_sealed.return_value = False
        root_ca, intermediate_ca, _, _ = _generate_intermediate_chain()
        with tempfile.TemporaryDirectory() as temp_dir:
            # Write the CA cert to the temp dir
            ca_cert_path = temp_dir + "/ca.pem"
            cert_path = temp_dir + "/cert.pem"
            with open(ca_cert_path, "w") as f:
                f.write(f"{intermediate_ca}\n{root_ca}")
            with open(cert_path, "w") as f:
                f.write("some cert")
            peer_relation = testing.PeerRelation(
                endpoint="vault-peers",
                interface="vault-peer",
                local_unit_data={"node_api_address": "http://1.2.3.4"},
            )
            cert_transfer_relation = testing.Relation(
                endpoint="send-ca-cert",
                interface="certificate_transfer",
                remote_app_name="whatever",
            )
            certs_mount = testing.Mount(
                location="/vault/certs",
                source=temp_dir,
            )
            config_mount = testing.Mount(
                location="/vault/config",
                source=temp_dir,
            )
            vault_container = testing.Container(
                name="vault",
                can_connect=True,
                mounts={
                    "certs": certs_mount,
                    "config": config_mount,
                },
            )
            certs_storage = testing.Storage(
                name="certs",
            )
            config_storage = testing.Storage(
                name="config",
            )
            approle_secret = testing.Secret(
                label=VAULT_CHARM_APPROLE_SECRET_LABEL,
                tracked_content={"role-id": "some role id", "secret-id": "some secret"},
                owner="app",
            )
            ca_certificate_secret = testing.Secret(
                label=CA_CERTIFICATE_JUJU_SECRET_LABEL,
                tracked_content={"privatekey": "some private key", "certificate": "some cert"},
                owner="app",
            )
            state_in = testing.State(
                containers=[vault_container],
                storages=[certs_storage, config_storage],
                secrets=[approle_secret, ca_certificate_secret],
                leader=True,
                relations=[peer_relation, cert_transfer_relation],
            )

            self.ctx.run(self.ctx.on.relation_joined(cert_transfer_relation), state_in)

            add_certificates.assert_called_once_with(
                certificates={str(intermediate_ca), str(root_ca)},
                relation_id=cert_transfer_relation.id,
            )

    @patch("vault.vault_client.VaultClient.enable_audit_device", new=Mock)
    @patch("vault.vault_client.VaultClient.is_active", new=Mock)
    @patch("vault.vault_client.VaultClient.is_sealed")
    @patch("vault.vault_client.VaultClient.is_active_or_standby", new=Mock)
    @patch("vault.vault_client.VaultClient.authenticate", new=Mock)
    @patch("vault.vault_client.VaultClient.is_initialized", new=Mock)
    @patch("vault.vault_client.VaultClient.is_api_available")
    @patch("vault.vault_client.VaultClient.is_raft_cluster_healthy", new=Mock)
    @patch(f"{CERTIFICATE_TRANSFER_LIB_PATH}.CertificateTransferProvides.add_certificates")
    def test_given_ca_cert_is_not_stored_when_certificate_transfer_relation_joins_then_ca_cert_is_not_advertised(
        self, add_certificates: MagicMock, is_api_available: MagicMock, is_sealed: MagicMock
    ):
        is_api_available.return_value = True
        is_sealed.return_value = False
        with tempfile.TemporaryDirectory() as temp_dir:
            peer_relation = testing.PeerRelation(
                endpoint="vault-peers",
                interface="vault-peer",
                local_unit_data={"node_api_address": "http://1.2.3.4"},
            )
            cert_transfer_relation = testing.Relation(
                endpoint="send-ca-cert",
                interface="certificate_transfer",
                remote_app_name="whatever",
            )
            config_mount = testing.Mount(
                location="/vault/config",
                source=temp_dir,
            )
            vault_container = testing.Container(
                name="vault",
                can_connect=True,
                mounts={
                    "config": config_mount,
                },
            )
            config_storage = testing.Storage(
                name="config",
            )
            approle_secret = testing.Secret(
                label=VAULT_CHARM_APPROLE_SECRET_LABEL,
                tracked_content={"role-id": "some role id", "secret-id": "some secret"},
                owner="app",
            )
            state_in = testing.State(
                containers=[vault_container],
                storages=[config_storage],
                secrets=[approle_secret],
                leader=True,
                relations=[peer_relation, cert_transfer_relation],
            )

            self.ctx.run(self.ctx.on.relation_joined(cert_transfer_relation), state_in)

            add_certificates.assert_not_called()

    @patch("container.Container.pull")
    def test_given_pebble_connection_drops_when_certificate_transfer_relation_joins_then_hook_does_not_fail(
        self, container_pull: MagicMock
    ):
        container_pull.side_effect = PebbleConnectionError("Pebble unavailable")
        cert_transfer_relation = testing.Relation(
            endpoint="send-ca-cert",
            interface="certificate_transfer",
            remote_app_name="whatever",
        )
        vault_container = testing.Container(name="vault", can_connect=True)
        state_in = testing.State(
            containers=[vault_container],
            relations=[cert_transfer_relation],
        )

        self.ctx.run(self.ctx.on.relation_joined(cert_transfer_relation), state_in)

        container_pull.assert_called_once()

    @patch(f"{VAULT_MANAGERS_PATH}.TLSManager.pull_tls_file_from_workload")
    def test_given_pebble_is_unavailable_when_update_status_runs_then_ca_transfer_is_skipped(
        self, pull_tls_file_from_workload: MagicMock
    ):
        vault_container = testing.Container(name="vault", can_connect=False)
        state_in = testing.State(containers=[vault_container])

        self.ctx.run(self.ctx.on.update_status(), state_in)

        pull_tls_file_from_workload.assert_not_called()

    @patch("vault.vault_client.VaultClient.enable_audit_device", new=Mock)
    @patch("vault.vault_client.VaultClient.is_active", new=Mock)
    @patch("vault.vault_client.VaultClient.is_seal_type_transit", new=Mock(return_value=False))
    @patch("vault.vault_client.VaultClient.is_sealed", new=Mock)
    @patch("vault.vault_client.VaultClient.is_initialized", new=Mock)
    @patch("vault.vault_client.VaultClient.is_api_available", new=Mock)
    @patch("vault.vault_client.VaultClient.is_raft_cluster_healthy", new=Mock)
    @patch(f"{VAULT_MANAGERS_PATH}.generate_ca")
    @patch(f"{VAULT_MANAGERS_PATH}.generate_certificate")
    @patch(f"{VAULT_MANAGERS_PATH}.generate_vault_ca_certificate")
    def test_given_no_tls_relation_and_ca_secret_exists_but_no_certs_in_workload_when_configure_self_signed_certificates_then_certs_pushed(
        self,
        patch_generate_vault_ca_certificate: MagicMock,
        patch_generate_certificate: MagicMock,
        patch_generate_ca: MagicMock,
    ):
        self_signed_private_key = generate_private_key()
        self_signed_ca_private_key = generate_private_key()
        self_signed_ca_certificate = generate_ca(
            common_name=VAULT_CA_SUBJECT,
            private_key=self_signed_ca_private_key,
            validity=timedelta(days=365),
        )
        self_signed_csr = generate_csr(
            private_key=self_signed_private_key,
            common_name="my.domain",
        )
        self_signed_certificate = generate_certificate(
            csr=self_signed_csr,
            ca=self_signed_ca_certificate,
            ca_private_key=self_signed_ca_private_key,
            validity=timedelta(days=365),
        )
        patch_generate_ca.return_value = self_signed_ca_certificate
        patch_generate_certificate.return_value = self_signed_certificate

        with tempfile.TemporaryDirectory() as temp_dir:
            peer_relation = testing.PeerRelation(
                endpoint="vault-peers",
                interface="vault-peer",
                local_unit_data={"node_api_address": "http://1.2.3.4"},
            )
            certs_mount = testing.Mount(
                location="/vault/certs",
                source=temp_dir,
            )
            config_mount = testing.Mount(
                location="/vault/config",
                source=temp_dir,
            )
            vault_container = testing.Container(
                name="vault",
                can_connect=True,
                mounts={
                    "certs": certs_mount,
                    "config": config_mount,
                },
            )
            certs_storage = testing.Storage(
                name="certs",
            )
            config_storage = testing.Storage(
                name="config",
            )
            ca_certificate_secret = testing.Secret(
                label="self-signed-vault-ca-certificate",
                tracked_content={
                    "privatekey": str(self_signed_ca_private_key),
                    "certificate": str(self_signed_ca_certificate),
                },
                owner="app",
            )
            state_in = testing.State(
                containers=[vault_container],
                storages=[certs_storage, config_storage],
                secrets=[ca_certificate_secret],
                leader=True,
                relations=[peer_relation],
            )
            tls_integration_private_key = generate_private_key()
            tls_integration_ca_private_key = generate_private_key()
            tls_integration_ca_certificate = generate_ca(
                common_name="tls integration ca",
                private_key=tls_integration_ca_private_key,
                validity=timedelta(days=365),
            )
            tls_integration_csr = generate_csr(
                private_key=tls_integration_private_key,
                common_name="my.domain",
            )
            tls_integration_certificate = generate_certificate(
                csr=tls_integration_csr,
                ca=tls_integration_ca_certificate,
                ca_private_key=tls_integration_ca_private_key,
                validity=timedelta(days=365),
            )
            with open(temp_dir + "/ca.pem", "w") as f:
                f.write(str(tls_integration_ca_certificate))
            with open(temp_dir + "/cert.pem", "w") as f:
                f.write(str(tls_integration_certificate))

            self.ctx.run(self.ctx.on.update_status(), state_in)

            patch_generate_vault_ca_certificate.assert_not_called()

            with open(temp_dir + "/ca.pem", "r") as f:
                assert f.read() == str(self_signed_ca_certificate)
            with open(temp_dir + "/cert.pem", "r") as f:
                assert f.read() == str(self_signed_certificate)
