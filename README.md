# trivy-exporter
Run scanners on local FS and all docker containers running on a machine then produce metrics identical to those of the official trivy operator.

## Upgrade Trivy

This exporter runs as root with access to the docker socket and the host's root filesystem, so the Trivy binary is copied from the official image pinned by digest (see `Dockerfile`). To upgrade, pick a release that has been out for a few weeks and resolve its digest:

```
docker buildx imagetools inspect ghcr.io/aquasecurity/trivy:<version>
```

Never use a tag alone or an unverified download.

## Build and test docker image

```
docker build -t trivy-exporter-dev .
docker run -it --rm --name trivy-dev -v /var/run/docker.sock:/var/run/docker.sock:ro -v ./rootfs:/webapp/rootfs:ro -v ./data:/webapp/data -p 9000:9000 trivy-exporter-dev
```