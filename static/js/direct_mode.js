// Direct Mode: encrypt and decrypt through the API and present the results.

import { api } from "./api.js";
import { currentUser, saveEncryption, accountError, onAccountChange } from './account.js';
import { historyRecord, historyDetails, encryptionDetails } from './history_record.js';
import {exportData} from './export_data.js';
import {openExport, closeExport, downloadText} from './export_dialog.js';
import {plaintextFile, decryptionImport, MAX_FILE_BYTES, MAX_IMPORT_BYTES} from './file_io.js';
import {normalizePayload} from './input_normalization.js';
import {
  clear,
  clearFormError,
  copyButton,
  el,
  populateExamples,
  randomCount,
  randomFrameNumber,
  randomKey,
  readCipherFields,
  showFormError,
  showFormWarnings,
  syncCountMode,
  writeCipherFields,
} from "./dom.js";

const MAX_SEGMENT_ROWS = 16;

function outputRow(label, value, options = {}) {
  const row = el("div", { className: "output-row" });
  const head = el("div", { className: "output-head" }, el("span", { className: "output-label", text: label }));
  if (options.copy !== false) head.append(copyButton(() => value));
  const body = el("div", {
    className: `output-value${options.mono === false ? "" : " mono"}${options.tall ? " tall" : ""}`,
    text: value,
    dir: options.mono === false ? "auto" : null,
  });
  row.append(head, body);
  return row;
}

function stat(label, value) {
  return el("div", { className: "stat" }, el("span", { className: "stat-value mono", text: value }), el("span", { className: "stat-label", text: label }));
}

function plural(count, noun) {
  return `${count} ${noun}${count === 1 ? "" : "s"}`;
}

function segmentTable(result) {
  const rows = result.segments.slice(0, MAX_SEGMENT_ROWS).map((segment) =>
    el(
      "tr",
      {},
      el("td", { text: String(segment.index + 1) }),
      el("td", { text: segment.count_hex }),
      segment.fn === null ? null : el("td", { text: String(segment.fn) }),
      el("td", { text: String(segment.keystream_generated) }),
      el("td", { text: String(segment.keystream_used) }),
      el("td", { text: String(segment.keystream_unused) }),
    ),
  );
  const fnMode = result.segments[0].fn !== null;
  const heads = ["Segment", "COUNT", fnMode ? "FN" : null, "Generated", "Used", "Unused"].filter(Boolean);
  const table = el(
    "table",
    { className: "data-table mono" },
    el("thead", {}, el("tr", {}, ...heads.map((name) => el("th", { scope: "col", text: name })))),
    el("tbody", {}, ...rows),
  );
  const hidden = result.segment_count - rows.length;
  return el(
    "div",
    { className: "output-row" },
    el("div", { className: "output-head" }, el("span", { className: "output-label", text: "Frames" })),
    el("div", { className: "table-wrap" }, table),
    hidden > 0 ? el("p", { className: "hint", text: `Showing the first ${rows.length} of ${result.segment_count} segments.` }) : null,
  );
}

function fnNote(parameters) {
  if (parameters.count_mode !== "fn") return null;
  const { start_fn: fn, t1, t2, t3, start_count_hex: count } = parameters;
  return el("p", { className: "hint", text: `FN ${fn} gives T1 = ${t1}, T2 = ${t2}, T3 = ${t3}, so the first COUNT is ${count}.` });
}

function paddingNote(serialized) {
  if (!serialized.padding_bits) return null;
  return el("p", {
    className: "hint",
    text: `Hex and Base64 include ${plural(serialized.padding_bits, "padding bit")} at the end. These belong to the representation only, so keep the bit length of ${serialized.bit_length}.`,
  });
}

function a51LengthStats(result, inputLabel, outputLabel) {
  return el(
    "div",
    { className: "stats" },
    stat(inputLabel, `${result.keystream.bits_used} bits`),
    stat("Generated keystream", `${result.keystream.bits_generated} bits`),
    stat("Keystream used", `${result.keystream.bits_used} bits`),
    stat("Unused keystream", `${result.keystream.bits_unused} bits`),
    stat(outputLabel, `${result.keystream.bits_used} bits`),
    stat("Frames", String(result.segment_count)),
  );
}

function rc4LengthStats(bytes, inputLabel) {
  return el(
    "div",
    { className: "stats" },
    stat(inputLabel, plural(bytes, "byte")),
    stat(`${inputLabel} in bits`, `${bytes * 8} bits`),
    stat("Keystream used", plural(bytes, "byte")),
  );
}

function resultHeader(title, algorithmName, relation) {
  return [
    el("div", { className: "result-title" }, el("span", { className: "tick", "aria-hidden": "true", text: "✓" }), el("span", { text: `${title} with ${algorithmName}` })),
    el("p", { className: "relation mono", text: relation }),
  ];
}

function renderEncryptResult(target, result, handlers) {
  clear(target);
  const plaintextValue = result.plaintext.text ?? (result.plaintext.format === "binary" ? result.plaintext.binary : result.plaintext.hex);
  target.append(...[
    ...resultHeader("Encrypted", result.algorithm_name, result.relation),
    result.algorithm === "rc4"
      ? rc4LengthStats(result.plaintext.byte_length, "Plaintext")
      : a51LengthStats(result, "Plaintext length", "Ciphertext length"),
    outputRow("Plaintext", plaintextValue, { mono: result.plaintext.text === null }),
    outputRow("Ciphertext (hexadecimal)", result.ciphertext.hex),
    outputRow("Ciphertext (Base64)", result.ciphertext.base64),
    outputRow("Ciphertext (binary)", result.ciphertext.binary, { tall: true }),
    paddingNote(result.ciphertext),
    outputRow(result.algorithm === "rc4" ? "Keystream (hexadecimal)" : "Keystream used (hexadecimal)", result.keystream.hex),
    outputRow(result.algorithm === "rc4" ? "Keystream (binary)" : "Keystream used (binary)", result.keystream.binary, { tall: true }),
  ].filter(Boolean));
  if (result.algorithm === "a51") {
    target.append(segmentTable(result));
    const note = fnNote(result.parameters);
    if (note) target.append(note);
  }
  target.append(
    el("p", { className: "description", text: result.description }),
    el(
      "div",
      { className: "button-row" },
      el("button", { type: "button", className: "btn btn-primary", text: "Send to Decryption", onclick: handlers.sendToDecrypt }),
      el("button", { type: "button", className: "btn", text: "Export Record", onclick: handlers.exportRecord }),
      el("button", { type: "button", className: "btn", text: "Save to History", 'data-save-history': true, onclick: handlers.save }),
    ),
    el('p', { className: 'hint', role: 'status', 'data-save-status': true, text: 'Sign in to save this encryption.' }),
  );
}

function renderDecryptResult(target, result, request) {
  clear(target);
  const recovered = result.recovered;
  target.append(...resultHeader("Decrypted", result.algorithm_name, result.relation));
  target.append(
    result.algorithm === "rc4"
      ? rc4LengthStats(result.ciphertext.byte_length, "Ciphertext")
      : a51LengthStats(result, "Ciphertext length", "Recovered length"),
  );
  if (recovered.text !== null) {
    target.append(outputRow("Recovered plaintext", recovered.text, { mono: false }));
  } else {
    target.append(el("p", { className: "notice", text: recovered.message }));
  }
  target.append(
    outputRow("Recovered bytes (hexadecimal)", recovered.hex),
    outputRow("Recovered bits (binary)", recovered.binary, { tall: true }),
    outputRow(`Original ciphertext (${{ base64: "Base64", binary: "binary" }[result.ciphertext.encoding] || "hexadecimal"})`, result.ciphertext[result.ciphertext.encoding] ?? result.ciphertext.hex),
    outputRow(result.algorithm === "rc4" ? "Keystream (hexadecimal)" : "Keystream used (hexadecimal)", result.keystream.hex),
  );
  if (result.algorithm === "a51") {
    target.append(segmentTable(result));
    const note = fnNote(result.parameters);
    if (note) target.append(note);
  }
  target.append(el("p", { className: "description", text: result.description }));
  const format = recovered.text !== null ? 'text' : recovered.bit_length % 8 ? 'binary' : 'hex';
  const details = {key:request.key,plaintext:recovered[format],input_format:format,keystream:result.keystream.hex};
  target.append(el('button', {type:'button',className:'btn',text:'Export Results',onclick:()=>openExport(exportData(result.record,details),`${result.algorithm}-decryption`)}));
  if (recovered.bit_length % 8 === 0) {
    target.append(el('button',{type:'button',className:'btn',text:'Download recovered .txt',onclick:()=>downloadText('decrypted.txt',Uint8Array.from(recovered.hex.match(/../g),byte=>parseInt(byte,16)),'application/octet-stream')}));
  }
}

// Only for the length hint under the plaintext box. The server does the real conversion.
function lengthReadout(raw, format) {
  if (format === "text") {
    const bytes = new TextEncoder().encode(raw).length;
    return `${plural(bytes, "byte")} · ${bytes * 8} bits`;
  }
  if (format === "binary") {
    const bits = raw.replace(/\s/g, "").length;
    return `${bits} bits`;
  }
  const cleaned = normalizePayload({plaintext:raw,input_format:'hex'}).payload.plaintext;
  if (!/^[0-9a-fA-F]*$/.test(cleaned)) return 'Hex input will be checked before encryption.';
  const digits = cleaned.length;
  return `${plural(Math.ceil(digits / 2), "byte")} · ${Math.ceil(digits / 2) * 8} bits`;
}

export function initDirectMode(state) {
  const encryptForm = document.getElementById("encrypt-form");
  const decryptForm = document.getElementById("decrypt-form");
  const encryptResult = document.getElementById("encrypt-result");
  const decryptResult = document.getElementById("decrypt-result");
  const exampleSelect = document.getElementById("enc-example");
  const exampleNote = document.getElementById("enc-example-note");
  const readout = document.getElementById("enc-length-readout");
  const plaintext = encryptForm.elements.plaintext;
  const inputFormat = encryptForm.elements.input_format;
  let lastEncrypt = null;
  let fileTicket = 0, importTicket = 0;
  const fileNote = document.getElementById('enc-file-note');

  async function saveResult(entry, uid) {
    if (!entry || entry.saving || entry.saved) return;
    const button = encryptResult.querySelector('[data-save-history]');
    const status = encryptResult.querySelector('[data-save-status]');
    if (!uid) { state.setView('login'); return; }
    entry.saving = true;
    if (button) button.disabled = true;
    if (status) status.textContent = 'Saving to your history…';
    try {
      await saveEncryption(entry.result.record, entry.id, uid, encryptionDetails(entry.request, entry.result));
      entry.saved = true;
      if (status) status.textContent = 'Saved to your private history, including the key, plaintext, ciphertext, and keystream.';
      if (button) button.textContent = 'Saved to History';
    } catch (error) {
      if (status) status.textContent = `Encryption succeeded, but was not saved. ${accountError(error)}`;
    } finally {
      entry.saving = false;
      if (button) button.disabled = Boolean(entry.saved);
    }
  }
  let previousUser = currentUser()?.uid;
  onAccountChange((next) => {
    const changedAccount = previousUser && previousUser !== next?.uid;
    previousUser = next?.uid;
    if (!changedAccount) return;
    lastEncrypt = null;
    fileTicket++; importTicket++; closeExport(); fileNote.textContent = '';
    encryptForm.reset(); decryptForm.reset();
    clear(encryptResult); clear(decryptResult);
    clearFormError(encryptForm); clearFormError(decryptForm);
    showFormWarnings(encryptForm); showFormWarnings(decryptForm);
    syncCountMode(encryptForm); syncCountMode(decryptForm);
    state.emit('inputs');
  });

  const updateReadout = () => {
    readout.textContent = lengthReadout(plaintext.value, inputFormat.value);
    plaintext.classList.toggle("mono", inputFormat.value !== "text");
  };
  plaintext.addEventListener("input", updateReadout);
  plaintext.addEventListener('input', () => {fileTicket++;fileNote.textContent='';});
  inputFormat.addEventListener("change", updateReadout);

  for (const form of [encryptForm, decryptForm]) {
    form.elements.count_mode.addEventListener("change", () => syncCountMode(form));
  }

  async function submit(form, target, call, onSuccess) {
    const owner = currentUser()?.uid;
    const algorithm = state.algorithm;
    const snapshot = () => JSON.stringify([...new FormData(form)].filter(([,value])=>typeof value==='string'));
    const submittedFields = snapshot();
    clearFormError(form);
    showFormWarnings(form);
    const button = form.querySelector('button[type="submit"]');
    button.disabled = true;
    button.classList.add("is-busy");
    try {
      const result = await call();
      if (currentUser()?.uid === owner && state.algorithm === algorithm && snapshot() === submittedFields) {
        onSuccess(result);
        showFormWarnings(form,result.warnings);
      }
    } catch (error) {
      if (currentUser()?.uid === owner && state.algorithm === algorithm && snapshot() === submittedFields) {
        clear(target);
        showFormError(form, error, state.algorithm);
        showFormWarnings(form,error.warnings);
      }
    } finally {
      button.disabled = false;
      button.classList.remove("is-busy");
    }
  }

  function sendToDecrypt() {
    const { request, result } = lastEncrypt;
    decryptForm.elements.ciphertext.value = result.ciphertext.hex;
    decryptForm.elements.ciphertext_encoding.value = "hex";
    syncCiphertextFormat();
    decryptForm.elements.bit_length.value = result.ciphertext.padding_bits ? String(result.ciphertext.bit_length) : "";
    writeCipherFields(decryptForm, request.algorithm, request);
    clearFormError(decryptForm);
    clear(decryptResult);
    decryptForm.scrollIntoView({ behavior: "smooth", block: "start" });
    decryptForm.elements.ciphertext.focus({ preventScroll: true });
  }

  function exportRecord() {
    const { result } = lastEncrypt;
    openExport(exportData(result.record,encryptionDetails(lastEncrypt.request,result)),`${result.algorithm}-encryption`);
  }

  encryptForm.querySelectorAll("[data-random-key]").forEach((button) => {
    button.addEventListener("click", () => {
      const field = state.algorithm === "rc4" ? encryptForm.elements.rc4_key : encryptForm.elements.a51_key;
      field.value = randomKey(state.algorithm, encryptForm.elements.key_encoding.value);
      field.removeAttribute("aria-invalid");
      exampleSelect.value = "";
      exampleNote.textContent = "";
      clear(encryptResult);
    });
  });

  // COUNT and frame number buttons. Both modes get one, since either can be the input.
  for (const [selector, name, make] of [["[data-random-count]", "count", randomCount], ["[data-random-fn]", "fn", randomFrameNumber]]) {
    encryptForm.querySelector(selector)?.addEventListener("click", () => {
      encryptForm.elements[name].value = make();
      encryptForm.elements[name].removeAttribute("aria-invalid");
      exampleSelect.value = "";
      exampleNote.textContent = "";
      clear(encryptResult);
    });
  }

  // Binary ciphertext states every bit, so the meaningful-bits field only applies to hex and Base64.
  const bitLengthField = document.getElementById("dec-bit-length-field");
  const syncCiphertextFormat = () => {
    const binary = decryptForm.elements.ciphertext_encoding.value === "binary";
    bitLengthField.classList.toggle("is-off", binary);
    decryptForm.elements.bit_length.disabled = binary;
  };
  decryptForm.elements.ciphertext_encoding.addEventListener("change", syncCiphertextFormat);
  decryptForm.addEventListener("reset", () => window.setTimeout(syncCiphertextFormat));

  encryptForm.addEventListener("submit", (event) => {
    event.preventDefault();
    state.emit("inputs");
    const request = {
      ...readCipherFields(encryptForm, state.algorithm),
      plaintext: plaintext.value,
      input_format: inputFormat.value,
    };
    const owner = currentUser()?.uid;
    submit(encryptForm, encryptResult, () => api.encrypt(request), (result) => {
      if (currentUser()?.uid !== owner) return;
      writeCipherFields(encryptForm,request.algorithm,request);
      plaintext.value = request.plaintext;
      updateReadout();
      lastEncrypt = { request, result, id: crypto.randomUUID(), saved: false, saving: false };
      const entry = lastEncrypt;
      renderEncryptResult(encryptResult, result, { sendToDecrypt, exportRecord, save: () => saveResult(entry, currentUser()?.uid) });
      if (owner) saveResult(entry, owner);
    });
  });

  decryptForm.addEventListener("submit", (event) => {
    event.preventDefault();
    const request = {
      ...readCipherFields(decryptForm, state.algorithm),
      ciphertext: decryptForm.elements.ciphertext.value,
      ciphertext_encoding: decryptForm.elements.ciphertext_encoding.value,
    };
    if (state.algorithm === "a51" && request.ciphertext_encoding !== "binary") request.bit_length = decryptForm.elements.bit_length.value;
    submit(decryptForm, decryptResult, () => api.decrypt(request), (result) => {
      writeCipherFields(decryptForm,request.algorithm,request);
      decryptForm.elements.ciphertext.value = request.ciphertext;
      renderDecryptResult(decryptResult, result, request);
    });
  });

  function loadExample() {
    fileTicket++; fileNote.textContent=''; showFormWarnings(encryptForm);
    const example = state.examples.find((item) => item.id === exampleSelect.value);
    clearFormError(encryptForm);
    if (!example) {
      showFormError(encryptForm, { message: "Choose an example from the list first.", field: null }, state.algorithm);
      return;
    }
    plaintext.value = example.fields.plaintext;
    inputFormat.value = example.fields.input_format;
    writeCipherFields(encryptForm, example.algorithm, example.fields);
    clear(encryptResult);
    updateReadout();
    state.emit("inputs");
    exampleNote.textContent = example.published_ciphertext
      ? `${example.description} Expected ciphertext (${example.reference}): ${example.published_ciphertext}`
      : example.description;
  }
  document.getElementById("enc-load").addEventListener("click", loadExample);
  exampleSelect.addEventListener("change", () => {
    if (exampleSelect.value) loadExample();
  });

  document.getElementById("enc-clear").addEventListener("click", () => {
    fileTicket++; fileNote.textContent=''; showFormWarnings(encryptForm);
    encryptForm.reset();
    syncCountMode(encryptForm);
    clear(encryptResult);
    clearFormError(encryptForm);
    exampleNote.textContent = "";
    lastEncrypt = null;
    updateReadout();
    state.emit("inputs");
  });

  document.getElementById("dec-clear").addEventListener("click", () => {
    importTicket++; showFormWarnings(decryptForm);
    decryptForm.reset();
    syncCountMode(decryptForm);
    clear(decryptResult);
    clearFormError(decryptForm);
  });

  document.getElementById('enc-file').addEventListener('change', async event => {
    const file = event.target.files[0]; event.target.value='';
    if (!file) return;
    const ticket=++fileTicket, owner=currentUser()?.uid;
    clearFormError(encryptForm); showFormWarnings(encryptForm);
    try {
      if (!/\.txt$/i.test(file.name)) throw new Error('Choose a .txt file.');
      if (file.size > MAX_FILE_BYTES) throw new Error('This file exceeds the 16 KiB message limit. Split it into smaller files; no content was truncated.');
      const loaded=plaintextFile(new Uint8Array(await file.arrayBuffer()));
      if(ticket!==fileTicket || currentUser()?.uid!==owner) return;
      plaintext.value=loaded.plaintext; inputFormat.value=loaded.input_format;
      fileNote.textContent=`${file.name} (${file.size} bytes). ${loaded.warning}`;
      lastEncrypt=null; clear(encryptResult); updateReadout(); state.emit('inputs');
    } catch(error) {if(ticket===fileTicket) showFormError(encryptForm,{message:error.message,field:'plaintext'},state.algorithm);}
  });

  document.getElementById("dec-import").addEventListener("change", async (event) => {
    const file = event.target.files[0];
    event.target.value = "";
    if (!file) return;
    const ticket=++importTicket, owner=currentUser()?.uid;
    clearFormError(decryptForm);
    showFormWarnings(decryptForm);
    try {
      if (!/\.(txt|json)$/i.test(file.name)) throw new Error('Choose a TXT or JSON export.');
      if (file.size > MAX_IMPORT_BYTES) throw new Error('The import file exceeds 1 MiB.');
      const text = new TextDecoder('utf-8',{fatal:true}).decode(await file.arrayBuffer());
      if(ticket!==importTicket || currentUser()?.uid!==owner) return;
      const imported=decryptionImport(text,file.name,{...readCipherFields(decryptForm,state.algorithm),ciphertext_encoding:decryptForm.elements.ciphertext_encoding.value});
      const request=imported.request;
      state.setAlgorithm(request.algorithm);
      clear(decryptResult); writeCipherFields(decryptForm,request.algorithm,request);
      decryptForm.elements.ciphertext.value=request.ciphertext;
      decryptForm.elements.ciphertext_encoding.value=request.ciphertext_encoding;
      syncCiphertextFormat();
      decryptForm.elements.bit_length.value=String(request.bit_length ?? '');
      showFormWarnings(decryptForm,imported.warnings);
      const keyField = request.algorithm === 'rc4' ? decryptForm.elements.rc4_key : decryptForm.elements.a51_key;
      keyField.focus();
    } catch(error) {
      if(ticket===importTicket) showFormError(decryptForm,{message:error instanceof TypeError ? 'This import is not readable UTF-8 text.' : error.message,field:null},state.algorithm);
    }
  });

  window.addEventListener('history:open', (event) => {
    try {
      const record = historyRecord(event.detail);
      const details = historyDetails(event.detail.details, record);
      state.setAlgorithm(record.algorithm);
      state.setView('workspace');
      decryptForm.reset();
      clearFormError(decryptForm); clear(decryptResult);
      showFormWarnings(decryptForm); importTicket++;
      decryptForm.elements.ciphertext.value = record.ciphertext;
      decryptForm.elements.ciphertext_encoding.value = record.encoding;
      syncCiphertextFormat();
      decryptForm.elements.bit_length.value = String(record.bit_length);
      writeCipherFields(decryptForm, record.algorithm, {
        key: details?.key || '', key_encoding: record.key_encoding || 'hex', direction: record.direction,
        count_mode: record.count_mode, count: String(record.start_count ?? ''), fn: String(record.start_fn ?? ''),
      });
      syncCountMode(decryptForm);
      const keyField = record.algorithm === 'rc4' ? decryptForm.elements.rc4_key : decryptForm.elements.a51_key;
      decryptForm.scrollIntoView({behavior: 'smooth', block: 'start'});
      keyField.focus({preventScroll: true});
    } catch (error) { showFormError(decryptForm, error, state.algorithm); }
  });

  function onAlgorithmChange() {
    fileTicket++; importTicket++; fileNote.textContent=''; closeExport();
    populateExamples(exampleSelect, state.examples, state.algorithm);
    exampleNote.textContent = "";
    clear(encryptResult);
    clear(decryptResult);
    clearFormError(encryptForm);
    clearFormError(decryptForm);
    showFormWarnings(encryptForm); showFormWarnings(decryptForm);
    lastEncrypt = null;
  }

  state.subscribe((change) => {
    if (change === "algorithm") onAlgorithmChange();
  });
  onAlgorithmChange();
  updateReadout();
}
