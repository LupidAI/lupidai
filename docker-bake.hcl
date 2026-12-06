# Canonical multi-image build entry point for Docker Build Cloud.
#
# Usage:
#   docker buildx bake --builder cloud-5ku11-lupid                    # build all targets
#   docker buildx bake --builder cloud-5ku11-lupid agentum            # one target
#   docker buildx bake --builder cloud-5ku11-lupid --push             # build + push
#   IMAGE_TAG=v1.2.3 docker buildx bake --builder cloud-5ku11-lupid
#
# Or set DOCKER_BUILDX_BUILDER=cloud-5ku11-lupid in your shell once and drop --builder.
#
# Docker Build Cloud caches automatically inside the cloud builder, so a cold local
# clone gets a warm cache from previous team builds without any extra config. The
# `type=inline` cache below additionally embeds the build graph into pushed images
# so a `docker pull` of the latest image primes any other builder (CI, another laptop)
# without needing access to the cloud builder.
#
# Multi-platform: arm64 + amd64 are built natively on the cloud (no QEMU); on a local
# builder this would double the build time, which is why platforms is only set here.

variable "IMAGE_TAG" {
  default = "dev"
}

variable "REGISTRY" {
  default = "agentum"
}

group "default" {
  targets = ["agentum", "frontend", "pdp"]
}

target "_common" {
  platforms = ["linux/amd64", "linux/arm64"]
  cache-from = ["type=inline"]
  cache-to   = ["type=inline"]
}

target "agentum" {
  inherits   = ["_common"]
  context    = "."
  dockerfile = "Dockerfile"
  tags       = ["${REGISTRY}/agentum:${IMAGE_TAG}"]
}

target "frontend" {
  inherits   = ["_common"]
  context    = "./frontend"
  dockerfile = "Dockerfile"
  tags       = ["${REGISTRY}/frontend:${IMAGE_TAG}"]
  args = {
    AGENTUM_API_INTERNAL_URL = "http://agentum:7071"
  }
}

target "pdp" {
  inherits   = ["_common"]
  context    = "."
  dockerfile = "crates/agentum-pdp/Dockerfile"
  tags       = ["${REGISTRY}/agentum-pdp:${IMAGE_TAG}"]
}
