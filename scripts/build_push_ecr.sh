#!/usr/bin/env bash
set -euo pipefail

REG="${ECR_REGISTRY:-867169974147.dkr.ecr.ap-south-1.amazonaws.com/salt-typhoon}"
TAG="${IMAGE_TAG:-2.4.0}"
REGION="${AWS_REGION:-ap-south-1}"

aws ecr get-login-password --region "$REGION" | docker login --username AWS --password-stdin "${REG%%/*}"

docker build -f Dockerfile.agent -t "${REG}/netsecops-agent:${TAG}" -t "${REG}/netsecops-agent:latest" .
docker push "${REG}/netsecops-agent:${TAG}"
docker push "${REG}/netsecops-agent:latest"

docker build -f Dockerfile.orchestrator -t "${REG}/orchestrator-ui:${TAG}" -t "${REG}/orchestrator-ui:latest" .
docker push "${REG}/orchestrator-ui:${TAG}"
docker push "${REG}/orchestrator-ui:latest"

echo "PUSHED_UNIVERSAL_IMAGES_OK: ${REG}/netsecops-agent:${TAG} & ${REG}/orchestrator-ui:${TAG}"
