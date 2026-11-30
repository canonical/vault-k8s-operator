import logging
from collections import namedtuple
from pathlib import Path

import jubilant
import pytest

from config import (
    APP_NAME,
    GRAFANA_AGENT_APPLICATION_NAME,
    GRAFANA_AGENT_CHANNEL,
    GRAFANA_AGENT_REVISION,
    JUJU_FAST_INTERVAL,
    NUM_VAULT_UNITS,
    OTEL_COLLECTOR_APPLICATION_NAME,
    OTEL_COLLECTOR_CHANNEL,
    SHORT_TIMEOUT,
)
from helpers import (
    deploy_vault,
    fast_forward,
    get_vault_token_and_unseal_key,
    initialize_unseal_authorize_vault,
)

logger = logging.getLogger(__name__)

VaultInit = namedtuple("VaultInit", ["root_token", "unseal_key"])


@pytest.fixture(scope="module")
def cos_agent(charm_base: str) -> str:
    """Choose a COS subordinate that supports the Vault charm's base."""
    if charm_base == "ubuntu@26.04":
        return OTEL_COLLECTOR_APPLICATION_NAME
    return GRAFANA_AGENT_APPLICATION_NAME


@pytest.fixture(scope="module")
def deploy(
    juju: jubilant.Juju,
    vault_charm_path: Path,
    skip_deploy: bool,
    charm_base: str,
    cos_agent: str,
) -> VaultInit:
    """Build and deploy the application."""
    if skip_deploy:
        logger.info("Skipping deployment due to --no-deploy flag")
        root_token, key = get_vault_token_and_unseal_key(juju, APP_NAME)
        return VaultInit(root_token, key)
    deploy_vault(
        juju,
        charm_path=vault_charm_path,
        num_vaults=NUM_VAULT_UNITS,
    )
    if charm_base == "ubuntu@26.04":
        juju.deploy(cos_agent, cos_agent, base=charm_base, channel=OTEL_COLLECTOR_CHANNEL)
    else:
        juju.deploy(
            cos_agent,
            cos_agent,
            base=charm_base,
            channel=GRAFANA_AGENT_CHANNEL,
            revision=GRAFANA_AGENT_REVISION,
        )

    # When waiting for Vault to go to the blocked state, we may need an update
    # status event to recognize that the API is available, so we wait in
    # fast-forward.
    with fast_forward(juju, JUJU_FAST_INTERVAL):
        juju.wait(
            lambda s: (
                jubilant.all_blocked(s, APP_NAME)
                and len(s.apps[APP_NAME].units) == NUM_VAULT_UNITS
            ),
            timeout=1000,
        )
    root_token, unseal_key = initialize_unseal_authorize_vault(juju, APP_NAME)
    return VaultInit(root_token, unseal_key)


@pytest.mark.abort_on_fail
def test_given_cos_agent_deployed_when_integrated_then_vault_status_is_active(
    juju: jubilant.Juju, deploy: VaultInit, cos_agent: str
):
    juju.integrate(
        f"{APP_NAME}:cos-agent",
        f"{cos_agent}:cos-agent",
    )
    with fast_forward(juju, JUJU_FAST_INTERVAL):
        juju.wait(
            lambda s: jubilant.all_active(s, APP_NAME),
            timeout=SHORT_TIMEOUT,
        )
