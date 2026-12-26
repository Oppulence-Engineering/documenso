# Cryptographic PDF Signing & LTV Verification Runbook

Oppulence Sign seals completed PDFs with **PAdES-B-LTA** (`ETSI.CAdES.detached` + RFC 3161 TSA timestamp + DSS/VRI validation data) and records a detached post-seal SHA-256 verification proof (`EnvelopeSealProof`) verifiable via `/verify` and `GET /api/v2/verify/:sha256`.

---

## 1. Local Development Certificate (`.p12`)

For local development and CI tests only (never use self-signed certs in production):

```bash
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout signing.key -out signing.crt \
  -days 365 -subj "/CN=Oppulence Sign Local Dev"

openssl pkcs12 -export \
  -out cert.p12 \
  -inkey signing.key -in signing.crt \
  -passout pass:changeit
```

Set in `.env`:

```env
NEXT_PRIVATE_SIGNING_TRANSPORT="local"
NEXT_PRIVATE_SIGNING_LOCAL_FILE_PATH="./cert.p12"
NEXT_PRIVATE_SIGNING_PASSPHRASE="changeit"
# Non-production / offline CI only:
NEXT_PRIVATE_SIGNING_ALLOW_NO_TSA="true"
```

---

## 2. Production: Google Cloud HSM + BYO AATL Certificate Chain

For Adobe Approved Trust List (AATL) green-checkmark signatures without exposing private keys to the application container:

### Step 1: Create an Asymmetric HSM Key in GCP Cloud KMS

```bash
gcloud kms keyrings create oppulence-signing --location=us-east1

gcloud kms keys create aatl-doc-signer \
  --keyring=oppulence-signing \
  --location=us-east1 \
  --purpose=asymmetric-signing \
  --protection-level=hsm \
  --default-algorithm=rsa-sign-pkcs1-3072-sha256
```

### Step 2: Generate CSR & Obtain AATL Certificate + Chain

1. Generate a CSR backed by your HSM key version and submit it to your AATL Certificate Authority (e.g. DigiCert, GlobalSign, Entrust, SSL.com).
2. Assemble the full PEM certificate chain (`leaf.crt` + `intermediate.crt` + `root.crt`) into `chain.pem`.
3. Encode the leaf certificate (`leaf.crt`) and chain (`chain.pem`) as base64 (or mount them as read-only Kubernetes secrets / GCP Secret Manager paths).

### Step 3: Configure Oppulence Sign Environment Variables

```env
NEXT_PRIVATE_SIGNING_TRANSPORT="gcloud-hsm"
NEXT_PRIVATE_SIGNING_GCLOUD_HSM_KEY_PATH="projects/<project>/locations/us-east1/keyRings/oppulence-signing/cryptoKeys/aatl-doc-signer/cryptoKeyVersions/1"
NEXT_PRIVATE_SIGNING_GCLOUD_HSM_PUBLIC_CRT_FILE_CONTENTS="<base64-leaf-crt>"
NEXT_PRIVATE_SIGNING_GCLOUD_HSM_CERT_CHAIN_CONTENTS="<base64-full-chain-pem>"
# Or store PEM in GCP Secret Manager:
# NEXT_PRIVATE_SIGNING_GCLOUD_HSM_SECRET_MANAGER_CERT_PATH="projects/<project>/secrets/aatl-cert/versions/latest"
# Service account JSON (set both variables together, or omit both when using GKE Workload Identity / IRSA):
# GOOGLE_APPLICATION_CREDENTIALS="/tmp/gcp-sa.json"
# NEXT_PRIVATE_SIGNING_GCLOUD_APPLICATION_CREDENTIALS_CONTENTS="<base64-sa-json>"
```

---

## 3. RFC 3161 TSA Failover Configuration

Configure a comma-separated ordered list of RFC 3161 Timestamp Authorities. Oppulence Sign tries them in order and fails over cleanly on timeout or HTTP error:

```env
NEXT_PRIVATE_SIGNING_TIMESTAMP_AUTHORITY="https://timestamp.digicert.com,https://freetsa.org/tsr"
```

> **Fail-Closed Production Guarantee:** When `NODE_ENV=production`, sealing refuses to complete without a valid RFC 3161 timestamp unless `NEXT_PRIVATE_SIGNING_ALLOW_NO_TSA="true"` is explicitly set (intended strictly for air-gapped or staging environments).

---

## 4. Zero-Downtime Certificate Rotation & Expiry Alerts

Oppulence Sign monitors signing certificate expiration via the scheduled `internal.check-signing-cert-expiry` job and fires signed webhook alerts at **60, 30, and 14 days** before expiry:

```env
NEXT_PRIVATE_CERT_EXPIRY_ALERT_WEBHOOK_URL="https://ops.example.com/hooks/cert-expiry"
NEXT_PRIVATE_CERT_EXPIRY_ALERT_WEBHOOK_SECRET="whsec_..."
```

### Rotation Runbook

1. Provision new HSM key version `2` and obtain the renewed AATL certificate + chain.
2. Stage the new key/certificate in parallel without cutting over traffic:
   ```env
   NEXT_PRIVATE_SIGNING_GCLOUD_HSM_STAGED_KEY_PATH=".../cryptoKeyVersions/2"
   NEXT_PRIVATE_SIGNING_GCLOUD_HSM_STAGED_PUBLIC_CRT_FILE_CONTENTS="<base64-new-leaf>"
   NEXT_PRIVATE_SIGNING_GCLOUD_HSM_STAGED_CERT_CHAIN_CONTENTS="<base64-new-chain>"
   ```
3. Verify `/api/health` and run a staging seal dry-run.
4. Promote the staged key path and cert contents to the primary `NEXT_PRIVATE_SIGNING_GCLOUD_HSM_*` variables and roll containers.
5. Clear the `STAGED_*` variables once verified.

---

## 5. `pdfsig` LTV & Tamper Verification Commands

Install Poppler (`poppler-utils` on Debian/Ubuntu or `brew install poppler` on macOS) and verify any sealed PDF offline:

```bash
# Full signature, trust chain, and LTV validation
pdfsig sealed-contract.pdf

# Structural signature & digest validation without local OS trust store
pdfsig -nocert sealed-contract.pdf
```

Expected output confirms:
- `Signature Type: ETSI.CAdES.detached` (PAdES)
- `Signature Validation: Signature is Valid.`
- `Total document signed` (zero unauthorized incremental modifications after seal)
- Embedded RFC 3161 signing time & DSS validation structures when TSA is configured

### Public Zero-Upload Browser & API Verification

1. Compute the sealed PDF's SHA-256 digest locally (or drop the PDF on `/verify` — hashing runs 100% in the browser via Web Crypto with zero file upload):
   ```bash
   shasum -a 256 sealed-contract.pdf
   ```
2. Query the public verification registry:
   ```bash
   curl -s https://sign.example.com/api/v2/verify/<64-hex-sha256> | jq
   ```
   A valid unmodified PDF returns `"verified": true` along with `envelopeUuid`, `completedAt`, `aatlCertThumbprint`, `tsaSerial`, `tsaUrl`, `signerCount`, and `status`. Modifying even 1 byte produces a different SHA-256 hash and returns `"verified": false`.
