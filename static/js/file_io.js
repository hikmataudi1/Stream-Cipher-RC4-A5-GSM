import {normalizePayload} from './input_normalization.js';
import {parseExportText, TEXT_HEADER} from './export_data.js';
import {historyRecord} from './history_record.js';

export const MAX_FILE_BYTES = 16 * 1024;
export const MAX_IMPORT_BYTES = 1024 * 1024;
export function plaintextFile(bytes) {
  if (!bytes.length) throw new Error('This file is empty. Choose a file containing a message.');
  if (bytes.length > MAX_FILE_BYTES) throw new Error('This file exceeds the 16 KiB message limit. Split it into smaller files; no content was truncated.');
  try {
    const plaintext = new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes);
    // HTML textareas normalize CRLF to LF. Use hex to preserve exact file bytes.
    if (plaintext.includes('\r') || plaintext.includes('\0')) throw new Error('Use bytes');
    return {plaintext,input_format:'text',warning:'Loaded as UTF-8 text. The file is processed when you select Encrypt.'};
  } catch {
    return {plaintext:Array.from(bytes, byte=>byte.toString(16).padStart(2,'0')).join('').toUpperCase(),input_format:'hex',warning:'Loaded as hex bytes to preserve the file exactly, including its encoding and line endings.'};
  }
}

export function decryptionImport(text, filename, current) {
  const trimmed = text.trim();
  if (!trimmed) throw new Error('This file is empty. Choose a file containing ciphertext.');
  const structured = /\.json$/i.test(filename) || trimmed.startsWith('{') || trimmed.startsWith(TEXT_HEADER);
  let data;
  if (structured) {
    try { data = parseExportText(text); }
    catch { throw new Error('This file is not valid JSON or a supported TXT export.'); }
    if (!data || typeof data !== 'object' || Array.isArray(data)) throw new Error('The export must contain named fields.');
  } else data = {[current.ciphertext_encoding === 'base64' ? 'ciphertext_base64' : 'ciphertext']:text};
  let settings = data.settings;
  if (data.record_type === 'eece455.stream-cipher.ciphertext') settings = data; // Legacy full records.
  if (settings !== undefined && (!settings || typeof settings !== 'object' || Array.isArray(settings))) throw new Error('Invalid cipher settings.');
  const request = {...current, key:'', bit_length:''}, warnings = [];
  if (settings) {
    if (!['rc4','a51'].includes(settings.algorithm)) throw new Error('The file specifies an unsupported cipher.');
    Object.assign(request,{algorithm:settings.algorithm,key_encoding:settings.key_encoding || 'hex',direction:settings.direction,count_mode:settings.count_mode,count:String(settings.start_count ?? ''),fn:String(settings.start_fn ?? ''),bit_length:settings.bit_length});
  } else warnings.push({message:'No cipher settings were included. Check the selected algorithm, key encoding, frame settings, and meaningful bit length before decrypting.'});
  if (typeof data.ciphertext === 'string') {
    request.ciphertext = data.ciphertext;
    request.ciphertext_encoding = data.record_type && data.encoding === 'base64' ? 'base64' : 'hex';
  } else if (typeof data.ciphertext_base64 === 'string') {
    request.ciphertext = data.ciphertext_base64; request.ciphertext_encoding='base64';
  } else if (typeof data.ciphertext_binary === 'string' && /^[01]+$/.test(data.ciphertext_binary)) {
    const bits = data.ciphertext_binary;
    request.ciphertext = bits.padEnd(Math.ceil(bits.length/8)*8,'0').match(/.{8}/g).map(byte=>parseInt(byte,2).toString(16).padStart(2,'0')).join('');
    request.ciphertext_encoding='hex'; request.bit_length=bits.length;
  } else throw new Error('This file has no ciphertext. Export a ciphertext field to import it for decryption.');
  const key = data.key ?? data.details?.key;
  if (key !== undefined && typeof key !== 'string') throw new Error('The saved key must be text.');
  request.key = key ?? '';
  if (!request.key) warnings.push({message:'No key was included. Enter the original key to decrypt.'});
  const normalized = normalizePayload(request);
  if (normalized.payload.ciphertext_encoding === 'hex') {
    if (!/^(?:[0-9A-F]{2})+$/.test(normalized.payload.ciphertext)) throw new Error('The ciphertext contains invalid hex characters.');
  } else {
    try {
      const raw=normalized.payload.ciphertext;
      if (btoa(atob(raw)) !== raw) throw new Error('Invalid padding');
    } catch { throw new Error('The ciphertext is not valid Base64.'); }
  }
  const hex = normalized.payload.ciphertext_encoding === 'hex' ? normalized.payload.ciphertext : Array.from(atob(normalized.payload.ciphertext), c=>c.charCodeAt(0).toString(16).padStart(2,'0')).join('').toUpperCase();
  if (hex.length > MAX_FILE_BYTES*2) throw new Error('The ciphertext exceeds the 16 KiB message limit.');
  if (normalized.payload.algorithm === 'rc4' && normalized.payload.bit_length && Number(normalized.payload.bit_length) !== hex.length*4) throw new Error('RC4 ciphertext must contain complete bytes. Select A5/1 if this is a partial-bit A5/1 export.');
  if (settings) historyRecord({...settings,encoding:'hex',ciphertext:hex});
  return {request:normalized.payload,warnings:[...warnings,...normalized.warnings]};
}
