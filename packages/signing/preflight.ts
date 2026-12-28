import { checkActiveSigner, verifyActiveIdentity } from './helpers/check-active-signer';

// Provider errors and certificate diagnostics can include private URLs and key paths.
process.exitCode = 1;
const check = process.argv[2] === '--identity-only' ? verifyActiveIdentity : checkActiveSigner;
check().then(
  () => {
    process.exitCode = 0;
    console.log('Signing preflight passed');
  },
  () => {
    console.error('Signing preflight failed');
  },
);
