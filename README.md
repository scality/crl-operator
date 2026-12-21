[![GitHub release](https://img.shields.io/github/release/scality/crl-operator.svg)](https://github.com/scality/crl-operator/releases/latest)
[![Post Merge](https://github.com/scality/crl-operator/actions/workflows/post-merge.yaml/badge.svg)](https://github.com/scality/crl-operator/actions/workflows/post-merge.yaml)


# crl-operator

A Kubernetes operator for managing Certificate Revocation Lists (CRLs) in your cluster
based on ClusterIssuer/Issuer resources from cert-manager.

## Description

The CRL Operator provides automated management of Certificate Revocation Lists within
Kubernetes environments. It enables cluster administrators to deploy, update, and maintain
CRLs as custom resources.

The CRL can also be exposed in a Pod via an NGINX server, allowing clients to retrieve
the CRL using HTTP requests internally using a Kubernetes Service or externally via
an Ingress resource (that can be managed by the operator as well).

The operator handles CRL lifecycle management, periodic updates, and patch of ClusterIssuer/Issuer
resources from cert-manager to include CRL distribution points.

## Getting Started

### Prerequisites
- Go, at the version in `go.mod`
- docker
- kubectl
- Access to a Kubernetes v1.32+ cluster

### To Deploy on the cluster
**Build and push your image to the location specified by `IMG`:**

```sh
make docker-build docker-push IMG=<some-registry>/crl-operator:tag
```

**NOTE:** This image ought to be published in the personal registry you specified.
And it is required to have access to pull the image from the working environment.
Make sure you have the proper permission to the registry if the above commands don't work.

**Install the CRDs into the cluster:**

```sh
make install
```

**Deploy the Manager to the cluster with the image specified by `IMG`:**

```sh
make deploy IMG=<some-registry>/crl-operator:tag
```

> **NOTE**: If you encounter RBAC errors, you may need to grant yourself cluster-admin
privileges or be logged in as admin.

**Create instances of your solution**
You can apply the samples (examples) from the config/sample:

```sh
kubectl apply -k config/samples/
```

>**NOTE**: Ensure to update the sample CRs to fit your needs before applying them to the cluster.

### To Uninstall

**Delete the instances (CRs) from the cluster:**

```sh
kubectl delete -k config/samples/
```

**Delete the APIs(CRDs) from the cluster:**

```sh
make uninstall
```

**UnDeploy the controller from the cluster:**

```sh
make undeploy
```

### OCI manifests artifact

Each build also publishes the `config/` tree as an OCI artifact
(`ghcr.io/scality/crl-operator-manifests:<version>`), pinned to the matching
controller image, so Flux can deploy crl-operator straight from it:

```yaml
apiVersion: source.toolkit.fluxcd.io/v1
kind: OCIRepository
metadata:
  name: crl-operator
  namespace: flux-system
spec:
  interval: 1h
  url: oci://ghcr.io/scality/crl-operator-manifests
  ref:
    tag: latest
---
apiVersion: kustomize.toolkit.fluxcd.io/v1
kind: Kustomization
metadata:
  name: crl-operator
  namespace: flux-system
spec:
  interval: 1h
  sourceRef:
    kind: OCIRepository
    name: crl-operator
  path: ./default
  prune: true
  wait: true
```

To publish the artifact manually (e.g. from a branch build):

```sh
make push-manifests VERSION=<version>
```

## Contributing

See [contributing](CONTRIBUTING.md) for details.

## Design

See [design](DESIGN.md) for details.

## License

Copyright 2025 Scality.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.

