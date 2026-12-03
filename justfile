# Vault K8s Operator justfile
#
# In CI, common.just is merged into this file by the prepare action.
# For local development, install just (https://just.systems) and run:
#   just --list

import? "https://raw.githubusercontent.com/canonical/identity-credentials-workflows/refs/tags/v3.3.0/common.just"

# Prepare host dependencies required by specific integration test suites.
pre-integration-test:
    #!/usr/bin/env bash
    set -euo pipefail

    if [ "${SUBSTRATE:-}" != "machine" ] || [ "${TEST_MODULE:-}" != "test_backup" ]; then
        echo "no pre-integration-test steps needed for ${SUBSTRATE:-unknown}/${TEST_MODULE:-all}"
        exit 0
    fi

    sudo apt-get update

    echo "Installing socat TLS proxy for backup tests..."
    sudo apt-get install --yes socat

    echo "Installing MicroCeph snap..."
    sudo snap install microceph
    sudo snap refresh --hold microceph

    echo "Bootstrapping MicroCeph cluster..."
    sudo microceph cluster bootstrap

    echo "Adding loop-file backed OSDs..."
    sudo microceph disk add loop,4G,3

    echo "Waiting for MicroCeph cluster to be healthy..."
    sudo microceph.ceph status
    health=""
    for i in $(seq 1 30); do
        health=$(sudo microceph.ceph health --format json | jq -r '.status')
        if [ "$health" = "HEALTH_OK" ]; then
            echo "Cluster is healthy."
            break
        fi
        echo "Waiting for cluster health... (attempt $i/30, current: $health)"
        sleep 10
    done
    if [ "$health" != "HEALTH_OK" ]; then
        echo "ERROR: Cluster did not become healthy after 300 seconds"
        exit 1
    fi

    echo "Enabling RGW (S3-compatible gateway) on port 7480..."
    sudo microceph enable rgw --port 7480

    echo "Waiting for RGW to be ready..."
    rgw_ready=false
    for i in $(seq 1 30); do
        if curl -s -o /dev/null -w "%{http_code}" http://127.0.0.1:7480 | grep -q "200\|403"; then
            echo "RGW is responding."
            rgw_ready=true
            break
        fi
        echo "Waiting for RGW... (attempt $i/30)"
        sleep 5
    done
    if [ "$rgw_ready" != "true" ]; then
        echo "ERROR: RGW did not become ready after 150 seconds"
        exit 1
    fi

    echo "Creating S3 user for Vault integration tests..."
    sudo microceph.radosgw-admin user create \
        --uid=vaultmicrocephtest \
        --display-name="Vault MicroCeph Test" \
        --access-key=vaultmicrocephtest \
        --secret-key=vaultmicrocephtest

    echo "Creating S3 bucket..."
    sudo apt-get install -y -qq s3cmd > /dev/null
    s3cmd --access_key=vaultmicrocephtest \
        --secret_key=vaultmicrocephtest \
        --host=127.0.0.1:7480 \
        --host-bucket="127.0.0.1:7480/%(bucket)" \
        --no-ssl \
        mb s3://vault-microceph-test

    echo "MicroCeph RGW setup complete."
    sudo microceph status
