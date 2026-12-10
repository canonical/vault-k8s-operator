import platform
from pathlib import Path

import yaml

# Juju architecture name for the host running the tests. Charm revisions are
# published per-architecture, so revision pins must be selected accordingly.
_ARCH = {"x86_64": "amd64", "aarch64": "arm64"}.get(platform.machine(), "amd64")

METADATA = yaml.safe_load(Path("./charmcraft.yaml").read_text())

APP_NAME: str = METADATA["name"]
GRAFANA_AGENT_APPLICATION_NAME = "grafana-agent"
GRAFANA_AGENT_CHANNEL = "1/stable"
GRAFANA_AGENT_REVISION = {"amd64": 605, "arm64": 606}[_ARCH]
OTEL_COLLECTOR_APPLICATION_NAME = "opentelemetry-collector"
OTEL_COLLECTOR_CHANNEL = "0.130/stable"
HAPROXY_APPLICATION_NAME = "haproxy"
HAPROXY_REVISION = 290
INGRESS_RELATION_NAME = "ingress"
MICROCEPH_S3_ACCESS_KEY = "vaultmicrocephtest"
MICROCEPH_S3_SECRET_KEY = "vaultmicrocephtest"
MICROCEPH_S3_BUCKET = "vault-microceph-test"
MICROCEPH_RGW_PORT = 7480
NUM_VAULT_UNITS = 3
PEER_RELATION_NAME = "vault-peers"
S3_INTEGRATOR_APPLICATION_NAME = "s3-integrator"
S3_INTEGRATOR_CHANNEL = "stable"
S3_INTEGRATOR_REVISION = {"amd64": 145, "arm64": 146}[_ARCH]
SELF_SIGNED_CERTIFICATES_APPLICATION_NAME = "self-signed-certificates"
SELF_SIGNED_CERTIFICATES_CHANNEL = "1/stable"
SELF_SIGNED_CERTIFICATES_REVISION = 317
VAULT_KV_REQUIRER_APPLICATION_NAME = "vault-kv-requirer"
VAULT_PKI_REQUIRER_APPLICATION_NAME = "tls-certificates-requirer"
VAULT_PKI_REQUIRER_CHANNEL = "latest/stable"

VAULT_KV_LIB_DIR = "lib/charms/vault_k8s/v0/vault_kv.py"
VAULT_KV_REQUIRER_CHARM_DIR = "tests/integration/vault_kv_requirer_operator"

MATCHING_COMMON_NAME = "example.com"
UNMATCHING_COMMON_NAME = "unmatching-the-requirer.com"
VAULT_PKI_REQUIRER_REVISION = 93

# There is a dependency here on the `idle_period` we use in `wait_for_idle()`.
# This value should be greater than the `idle_period` used, otherwise the
# `wait_for_idle` function may catch the charm executing the `update-status`
# hook and reset the timer. `idle_period` default is 15s.
JUJU_FAST_INTERVAL = "20s"

# How long to wait for apps to settle after integrating them, or configuring them. These events should be quick.
SHORT_TIMEOUT = 60 * 2
REFRESH_TIMEOUT = 60 * 10
