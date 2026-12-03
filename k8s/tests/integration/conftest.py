# Copyright 2024 Canonical Ltd.
# See LICENSE file for licensing details.
import logging
import os
import shutil
import subprocess
from collections.abc import Iterator
from pathlib import Path

import jubilant
import pytest
import yaml
from lightkube.core.client import Client as KubernetesClient
from lightkube.resources.core_v1 import Event, Pod

logger = logging.getLogger(__name__)

# jubilant's default ``wait_timeout`` is 180s, which is too short for several
# deploy/settle waits that don't pass an explicit timeout. Match the previous
# pytest-operator behaviour with a more generous default.
DEFAULT_WAIT_TIMEOUT = 60 * 10

_module_failures: set[str] = set()
_aborted_modules: set[str] = set()
# Modules with a failure in any phase (including fixture setup), used for diagnostics only.
_modules_with_errors: set[str] = set()


def _module_file(item: pytest.Item) -> str | None:
    return getattr(getattr(item, "module", None), "__file__", None)


def pytest_runtest_makereport(item: pytest.Item, call: pytest.CallInfo) -> None:
    """Track module failures for juju-crashdump and ``abort_on_fail`` handling."""
    if call.excinfo is None:
        return
    module_file = _module_file(item)
    if not module_file:
        return
    if call.when in ("setup", "call"):
        _modules_with_errors.add(module_file)
    if call.when != "call":
        return
    _module_failures.add(module_file)
    if item.get_closest_marker("abort_on_fail") is not None:
        _aborted_modules.add(module_file)


def pytest_runtest_setup(item: pytest.Item) -> None:
    """Skip remaining tests in a module once an ``abort_on_fail`` test has failed."""
    if item.get_closest_marker("abort_on_fail") is None:
        return
    if _module_file(item) in _aborted_modules:
        pytest.skip("Previous test marked with abort_on_fail failed in this module.")


@pytest.fixture(autouse=True, scope="module")
def set_juju_wait_timeout(juju: jubilant.Juju) -> None:
    """Raise the default ``juju.wait`` timeout for waits without an explicit one."""
    juju.wait_timeout = DEFAULT_WAIT_TIMEOUT


@pytest.fixture(autouse=True, scope="module")
def collect_juju_crashdump(juju: jubilant.Juju, request: pytest.FixtureRequest) -> Iterator[None]:
    """Run juju-crashdump before model teardown if any test in this module failed."""
    model = juju.model
    module_file = str(request.module.__file__)
    yield
    if module_file in _module_failures and model is not None:
        if not shutil.which("juju-crashdump"):
            logger.info("juju-crashdump not installed; skipping crashdump for model %s", model)
            return
        logger.info("Running juju-crashdump for model %s", model)
        subprocess.run(
            ["juju-crashdump", "-s", "-m", model, "-o", "."],
            check=False,
            timeout=120,
        )


@pytest.fixture(autouse=True, scope="module")
def dump_k8s_pod_logs(juju: jubilant.Juju, request: pytest.FixtureRequest) -> Iterator[None]:
    """Save pod logs, statuses and events of a failed module before its model is torn down.

    Workload logs (e.g. the Vault server's) are not part of `juju debug-log`. They are written
    next to the debug-logs when pytest-jubilant's `--juju-dump-logs` is set.
    """
    model = juju.model
    module_file = str(request.module.__file__)
    yield
    dump_dir = request.config.getoption("--juju-dump-logs")
    if not dump_dir or not model or module_file not in _modules_with_errors:
        return
    try:
        _write_k8s_diagnostics(namespace=model, out_dir=Path(dump_dir) / f"{model}-k8s")
    except Exception as e:  # diagnostics must never break teardown
        logger.warning("Failed to dump Kubernetes diagnostics for %s: %s", model, e)


def _write_k8s_diagnostics(namespace: str, out_dir: Path) -> None:
    client = KubernetesClient()
    out_dir.mkdir(parents=True, exist_ok=True)
    events = client.list(Event, namespace=namespace)
    (out_dir / "events.yaml").write_text(yaml.safe_dump([e.to_dict() for e in events]))
    for pod in client.list(Pod, namespace=namespace):
        if not pod.metadata or not pod.metadata.name:
            continue
        name = pod.metadata.name
        (out_dir / f"{name}.status.yaml").write_text(
            yaml.safe_dump(pod.status.to_dict() if pod.status else {})
        )
        containers = (pod.spec.initContainers or []) + pod.spec.containers if pod.spec else []
        for container in containers:
            try:
                lines = client.log(name, namespace=namespace, container=container.name)
                (out_dir / f"{name}.{container.name}.log").write_text("".join(lines))
            except Exception as e:
                logger.warning("Failed to get logs of %s/%s: %s", name, container.name, e)
    logger.info("Wrote Kubernetes diagnostics for namespace %s to %s", namespace, out_dir)


def pytest_addoption(parser: pytest.Parser) -> None:
    parser.addoption(
        "--charm_path",
        action="store",
        default=None,
        help="Path to the charm to deploy for testing",
    )
    parser.addoption(
        "--kv_requirer_charm_path",
        action="store",
        default=None,
        help="Path to the vault-kv-requirer charm to deploy for testing",
    )
    parser.addoption(
        "--pki_requirer_charm_path",
        action="store",
        default=None,
        help="Path to the vault-pki-requirer charm to deploy for testing",
    )
    parser.addoption(
        "--no-deploy",
        action="store_true",
        default=False,
        help="Skip deployment and reuse existing model",
    )


def pytest_configure(config: pytest.Config) -> None:
    """Validate the options provided by the user and register custom markers.

    This is a pytest hook that is called after command line options have been parsed.

    Args:
      config: The pytest configuration object.
    """
    config.addinivalue_line("markers", "abort_on_fail: abort remaining tests in module on failure")
    charm_path = str(config.getoption("--charm_path"))
    kv_requirer_charm_path = str(config.getoption("--kv_requirer_charm_path"))
    if not charm_path:
        pytest.exit("The --charm_path option is required. Tests aborted.")
    if not os.path.exists(charm_path):
        pytest.exit(f"The path specified for the charm under test does not exist: {charm_path}")
    if kv_requirer_charm_path and kv_requirer_charm_path != "None":
        if not os.path.exists(kv_requirer_charm_path):
            pytest.exit(
                f"The path specified for KV Requirer does not exist: {kv_requirer_charm_path}"
            )


@pytest.fixture(scope="session")
def vault_charm_path(request: pytest.FixtureRequest) -> Path | None:
    charm_path = request.config.getoption("--charm_path")
    if charm_path:
        return Path(charm_path)
    return None


@pytest.fixture(scope="session")
def kv_requirer_charm_path(request: pytest.FixtureRequest) -> Path | None:
    path = request.config.getoption("--kv_requirer_charm_path")
    if not path:
        return None
    return Path(str(path)).resolve()


@pytest.fixture(scope="session")
def pki_requirer_charm_path(request: pytest.FixtureRequest) -> Path | None:
    path = request.config.getoption("--pki_requirer_charm_path")
    return Path(path) if path else None


@pytest.fixture(scope="session")
def skip_deploy(request: pytest.FixtureRequest) -> bool:
    return bool(request.config.getoption("--no-deploy"))
