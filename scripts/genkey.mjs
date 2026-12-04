// Run once: npm run genkey. Prints the public key (for the Vault app) and the private key (a Worker secret).
import { generateKeyPairSync } from 'node:crypto';
const { privateKey, publicKey } = generateKeyPairSync('ed25519');
console.log('Put this in the Vault app (electron/license.json "publicKey"; the GitHub variable LICENSE_PUBLIC_KEY):');
console.log(publicKey.export({ type: 'spki', format: 'der' }).subarray(-32).toString('base64'));
console.log('\nKeep this secret (Worker secret LICENSE_PRIVATE_KEY, base64 of the PEM):');
console.log(Buffer.from(privateKey.export({ type: 'pkcs8', format: 'pem' })).toString('base64'));
