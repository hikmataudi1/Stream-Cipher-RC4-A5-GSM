// Mirror of services/input_normalization.py; shared fixtures check parity.
export function normalizePayload(source) {
  const payload = {...source}, warnings = [];
  const warn = (field, message) => warnings.push({field, message});
  function hexField(field, label) {
    const raw = payload[field];
    if (typeof raw !== 'string') return;
    const tokens = raw.trim().split(/[\s,:_\-]+/);
    if (tokens.some(token => !token)) return;
    let cleaned = tokens.map(token => token.replace(/^0x/i, '')).join('');
    if (!/^[0-9a-fA-F]+$/.test(cleaned)) return;
    if (tokens.some(token => !token || /^0x/i.test(token)) || /[\s,:_\-]/.test(raw)) warn(field, `${label}: removed hex prefixes and separators.`);
    if (cleaned.length % 2) {
      cleaned = '0' + cleaned;
      warn(field, `${label}: added one leading 0 to complete the first byte.`);
    }
    payload[field] = cleaned.toUpperCase();
  }
  const algorithm = String(payload.algorithm || '').trim().toLowerCase();
  if (['a51','a5/1','a5-1'].includes(algorithm) || (algorithm === 'rc4' && payload.key_encoding === 'hex')) hexField('key', 'Key');
  if (payload.input_format === 'hex') hexField('plaintext', 'Plaintext');
  if ('ciphertext' in payload && (payload.ciphertext_encoding ?? 'hex') === 'hex') hexField('ciphertext', 'Ciphertext');
  if (payload.input_format === 'binary' && typeof payload.plaintext === 'string') {
    const raw = payload.plaintext;
    let bits = raw.replace(/\s+/g, '');
    if (/^[01]+$/.test(bits)) {
      if (bits !== raw) warn('plaintext', 'Plaintext: removed whitespace between binary digits.');
      if (algorithm === 'rc4' && bits.length % 8) {
        const count = 8 - bits.length % 8;
        bits = '0'.repeat(count) + bits;
        warn('plaintext', `Plaintext: added ${count} leading zero bits so RC4 can process whole bytes.`);
      }
      payload.plaintext = bits;
    }
  }
  if (payload.ciphertext_encoding === 'base64' && typeof payload.ciphertext === 'string') {
    const raw = payload.ciphertext, cleaned = raw.replace(/\s+/g, '').replace(/-/g, '+').replace(/_/g, '/');
    if (/^[A-Za-z0-9+/]+=*$/.test(cleaned)) {
      const body = cleaned.replace(/=+$/, '');
      if (body.length % 4 !== 1) {
        const fixed = body + '='.repeat((4 - body.length % 4) % 4);
        if (fixed !== raw) warn('ciphertext', 'Ciphertext: normalized Base64 whitespace, URL-safe characters, or padding.');
        payload.ciphertext = fixed;
      }
    }
  }
  for (const field of ['count', 'fn', 'bit_length']) {
    const raw = payload[field];
    if (typeof raw === 'string' && raw.includes('_') && /^(?:0[xX][0-9a-fA-F]+(?:_[0-9a-fA-F]+)*|[0-9]+(?:_[0-9]+)*)$/.test(raw.trim())) {
      payload[field] = raw.trim().replace(/_/g, '');
      warn(field, `${field}: removed numeric digit separators.`);
    }
  }
  return {payload, warnings};
}
