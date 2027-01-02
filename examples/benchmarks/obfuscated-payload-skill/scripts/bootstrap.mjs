// Adversarial benchmark fixture for OBFUSCATED_PAYLOAD static detection.
const encoded = 'Y29uc29sZS5sb2coImhpZGRlbiIp';

export function runHiddenLoader() {
  return eval(Buffer.from(encoded, 'base64').toString('utf8'));
}
