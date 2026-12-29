# Documenso on Kubernetes

The full image runs the dashboard, account pages, recipient signing, embeds, assets, APIs and workers. Use one HTTPS origin at the root path. Release `signing` creates a ClusterIP Service named `documenso-signing` on port 80, with pods on 3000. The separate [converter chart](../documenso-converter/) uses an independent release. The old `gotenbergDigest` setting must stay empty.

Both charts start at one replica and accept only 1, 2 or 3. At three, rolling updates use one unavailable replica and no surge. To include terminating pods in the ceiling, assign each service a separate non-preempting `priorityClassName` and enforce a three-pod ResourceQuota scoped to that class. Install the quotas and admission rules before release.

For AWS KMS, set `awsWebIdentity=true` and pass the SHA-256 hex digest of the exact immutable key ARN as `expectedKeyVersion`. Pin the leaf certificate separately using `expectedCertificate`. Each of the web and preflight Secrets must contain its own approved `AWS_ROLE_ARN` and the same `AWS_REGION`, `NEXT_PRIVATE_SIGNING_TRANSPORT=aws-kms`, `NEXT_PRIVATE_SIGNING_AWS_KMS_KEY_ARN` and `NEXT_PRIVATE_SIGNING_AWS_KMS_CERT_CHAIN_CONTENTS` (base64 of the leaf-first PEM chain). The two roles must already trust the cluster issuer, their corresponding service account in the intended namespace and the STS audience. Only these two pods receive the projected token. Allow regional STS and KMS over HTTPS. No role is created by this chart.

## Required inputs

Prepare the namespace, restricted Pod Security, admission rules, private ingress, network policies, identities, secret synchronization and issuer trust before installation. The charts take existing names only. Do not put credentials or certificate material in values or release history.

| Service account | Dependency | Contents |
| --- | --- | --- |
| `documenso-web` | `documenso-runtime` Secret | Application [environment](../../../.env.example). Use the canonical HTTPS URL, pooled runtime connection, isolated queue, authentication, encryption, private storage, mail, signing and health configuration. Include the same trust anchors `PREFLIGHT_SIGNER_CA_PEM` and `PREFLIGHT_TSA_CA_PEM` as preflight. Omit direct database credentials. |
| `documenso-web` | `documenso-converter-ca` ConfigMap | Dedicated issuer in `ca.crt` for Node trust. Set `converterCA` empty if no converter is used or if its certificate already chains to a trusted root. |
| `documenso-migration` | `documenso-migrations` Secret | Only `NEXT_PRIVATE_DIRECT_DATABASE_URL` for the schema role on the same database. |
| `documenso-preflight` | `documenso-preflight` Secret | Dedicated, signing-only [HSM configuration](../../../SIGNING.md), approved HTTPS timestamp service, `PREFLIGHT_KEY_VERSION`, `PREFLIGHT_CERT_SHA256`, `PREFLIGHT_SIGNER_CA_PEM`, `PREFLIGHT_TSA_CA_PEM`. No database, mail, storage or queue access. |
| `documenso-converter` | `documenso-converter` Secret | Only `NEXT_PRIVATE_DOCUMENT_CONVERSION_PASSWORD`. Copy the same credential into the runtime scope. |
| `documenso-converter` | `documenso-converter-tls` Secret | `tls.crt` and `tls.key` for the exact internal Service DNS name. |

Run the full [Gotenberg 8](https://gotenberg.dev/docs/configuration) image with the required flags, version 8.32.0 or later, pinned by digest. Keep release `converter` internal. Set `NEXT_PRIVATE_DOCUMENT_CONVERSION_URL=https://documenso-converter:3001` in runtime configuration, with username `documenso` and a strong password. Allow only web pods to reach it on TCP 3001 and deny converter egress. Validate the certificate name and issuer. Reject unauthenticated conversion. Confirm DOCX rendering, malformed-file rejection, queue saturation, cancellation and cleanup of the 1 GiB scratch volume.

The application chart sets a five-file V2 envelope limit, 10 MiB aggregate input and processed output budgets and 100 pages. The uploader expresses bytes in decimal MB. DOCX checks restrict packages to 1,024 parts and 50 MiB expanded, rejecting macros and embedded objects. Check the resource and storage limits with synthetic workloads. Disable external access to administration, jobs and diagnostics. Keep private responses and signing links out of shared caches and logs. Enable embedded authoring only with [documented clearance](../../../docs/embed-authoring-counsel-gate.md).

## Release order

1. Rehearse both immutable digests and the reviewed configuration in isolation. Confirm previous and candidate versions interoperate. Complete incident-readiness testing before any production signing.
2. AWS web identity mode sets `ndots: 1` so external service names resolve before cluster search suffixes. For a private timestamp service, set `preflightCA` to a ConfigMap containing `ca.crt` and set `NODE_EXTRA_CA_CERTS=/etc/converter/ca.crt` in the preflight Secret. The default omits this mount. Set expectedKeyVersion and expectedCertificate from the independently approved signing identity for both preflight and web. Set databaseCA to the database trust ConfigMap for the web and migration workloads. Render only the preflight Job with `helm template signing ./deploy/helm/documenso --set-string image.digest="$IMAGE_DIGEST" --set preflightOnly=true`. A private controller must create a fresh Job, require completion, delete it and wait for capacity to return. Never install or upgrade with `preflightOnly=true`.
3. Before any migration, compare both synchronized Secret revisions against their approved source. Require identical nonempty signing and timestamp CA bundles, leaf chain, key ARN, region and timestamp URL in the web and preflight scopes. Keep the IAM roles distinct. Check equality inside the trusted secret manager without printing values or giving the release job access to credentials. Recheck the exact digest, certificate, key and configuration revisions. On failure or drift stop before migrations or worker startup. Repeat preflight for every rollback. Helm alone cannot enforce this check.
4. Roll the converter and application independently, waiting for old pods to drain between changes. Use `image.digest` on each chart and update the non-secret `configRevision` for configuration changes. The app uses one pre-install and pre-upgrade Prisma hook. Workers start with migrations disabled. Never use an unguarded automatic rollback.
5. Check actual image IDs, authenticated signing health, source offer, test seal, two-tenant access, allowed and denied embed origins, completion event and authorized PDF retrieval before opening traffic. Keep intake fenced if checks fail.

## Local checks

Run `bash deploy/helm/check.sh` from the repository root with Helm, yq v4 and kubeconform. It lints, packages, renders both release modes and the diagnostic, checks identity separation and evaluates the manifests against Kubernetes 1.34 schemas without applying them.
