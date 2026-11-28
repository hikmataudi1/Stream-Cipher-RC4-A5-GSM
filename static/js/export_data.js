// Pure export/import transformations: only checked fields enter the output.
export const EXPORT_FIELDS = {
  ciphertext: 'Ciphertext (hex)', ciphertext_base64: 'Ciphertext (Base64)',
  ciphertext_binary: 'Ciphertext (binary)', key: 'Secret key',
  keystream: 'Keystream (hex)', plaintext: 'Plaintext / recovered message',
  settings: 'Cipher settings and bit length', metadata: 'Saved title and date',
};
export const TEXT_HEADER = 'EECE455 EXPORT v1';

export function exportData(record, details = null, metadata = null) {
  const {ciphertext, ...settings} = record;
  const bytes = ciphertext.match(/../g).map(hex => parseInt(hex, 16));
  const data = {
    ciphertext,
    ciphertext_base64: btoa(String.fromCharCode(...bytes)),
    ciphertext_binary: bytes.map(byte => byte.toString(2).padStart(8, '0')).join('').slice(0, record.bit_length),
    settings,
  };
  if (details) {
    Object.assign(data, {key:details.key, plaintext:details.plaintext, keystream:details.keystream});
    settings.input_format = details.input_format;
  }
  if (metadata) data.metadata = metadata;
  return data;
}

export function serializeExport(data, fields, format) {
  const selected = Object.fromEntries(Object.keys(EXPORT_FIELDS).filter(field => fields.includes(field) && data[field] !== undefined).map(field => [field, data[field]]));
  const entries = Object.entries(selected);
  if (!entries.length) throw new Error('Select at least one field to export.');
  if (format === 'json') return JSON.stringify(selected, null, 2);
  if (format !== 'txt') throw new Error('Choose TXT or JSON.');
  if (entries.length === 1 && typeof entries[0][1] === 'string') return entries[0][1];
  // One JSON value per named line preserves whitespace and embedded line breaks.
  return TEXT_HEADER + '\n' + entries.map(([field, value]) => `${field}: ${JSON.stringify(value)}`).join('\n') + '\n';
}

export function parseExportText(text) {
  const trimmed = text.trim();
  if (!trimmed.startsWith(TEXT_HEADER + '\n') && !trimmed.startsWith(TEXT_HEADER + '\r\n')) return JSON.parse(text);
  const result = {};
  for (const line of trimmed.split(/\r?\n/).slice(1)) {
    if (!line.trim()) continue;
    const separator = line.indexOf(':');
    const field = line.slice(0, separator);
    if (separator < 1 || !Object.hasOwn(EXPORT_FIELDS, field) || Object.hasOwn(result, field)) throw new Error('Invalid export field.');
    result[field] = JSON.parse(line.slice(separator + 1));
  }
  return result;
}
