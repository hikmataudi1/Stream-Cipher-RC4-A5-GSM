// "Why they're not secure": four small attacks. Encryption and decryption always go through
// the real cipher API. Only the attacker's own arithmetic (XOR of ciphertexts) runs here.

import { api } from "./api.js";
import { clear, el, svg, toHex2 } from "./dom.js";

// Fixed demo keys, shown on screen: the point is what happens when they are misused.
const DEMO_PARAMS = {
  rc4: { algorithm: "rc4", key: "LabKey", key_encoding: "text" },
  a51: { algorithm: "a51", key: "1223456789ABCDEF", count_mode: "count", count: "0x134", fn: "", direction: "downlink" },
};
const DEMO_KEY_LABEL = { rc4: "LabKey (utf-8)", a51: "1223456789ABCDEF, COUNT 0x134" };

const encoder = new TextEncoder();
const hexToBytes = (hex) => Uint8Array.from(hex.match(/../g) || [], (pair) => parseInt(pair, 16));
const bytesToHex = (bytes) => Array.from(bytes, toHex2).join("");
const xorBytes = (a, b) => Uint8Array.from({ length: Math.min(a.length, b.length) }, (_, i) => a[i] ^ b[i]);
const printable = (bytes) => Array.from(bytes, (byte) => (byte >= 32 && byte < 127 ? String.fromCharCode(byte) : "·")).join("");
// Letters, digits, spaces and everyday punctuation: what a correct guess usually reveals.
const readable = (bytes) => bytes.length > 0 && /^[A-Za-z0-9 ,.!?'":;-]+$/.test(String.fromCharCode(...bytes));

function bigNumber(value) {
  const units = [[1e12, "trillion"], [1e9, "billion"], [1e6, "million"]];
  for (const [size, name] of units) if (value >= size) return `${(value / size).toFixed(1)} ${name}`;
  return Math.round(value).toLocaleString();
}

function rows(target, entries) {
  clear(target);
  for (const [label, value, className] of entries) {
    target.append(el("div", { className: `xor-row ${className || ""}` }, el("span", { text: label }), el("span", { text: value })));
  }
}

async function busy(button, task) {
  button.disabled = true;
  button.classList.add("is-busy");
  try {
    await task();
  } finally {
    button.disabled = false;
    button.classList.remove("is-busy");
  }
}

function failure(box, error) {
  box.textContent = error ? error.message : "";
  box.hidden = !error;
}

// --------------------------------------------------------------- 1. Keystream reuse

function initReuse(state) {
  const run = document.getElementById("reuse-run");
  const errorBox = document.getElementById("reuse-error");
  const result = document.getElementById("reuse-result");
  const table = document.getElementById("reuse-table");
  const verdict = document.getElementById("reuse-verdict");
  const crib = document.getElementById("reuse-crib");
  const pos = document.getElementById("reuse-pos");
  const posValue = document.getElementById("reuse-pos-value");
  const cribResult = document.getElementById("reuse-crib-result");
  const full = document.getElementById("reuse-full");
  let attack = null;

  function drag() {
    if (!attack) return;
    const guess = encoder.encode(crib.value);
    const room = attack.xor.length - guess.length;
    if (!guess.length || room < 0) {
      cribResult.textContent = "Type a guess no longer than the shorter message.";
      cribResult.className = "crib-line mono";
      return;
    }
    pos.max = String(room);
    if (Number(pos.value) > room) pos.value = String(room);
    const at = Number(pos.value);
    posValue.textContent = String(at);
    const found = xorBytes(guess, attack.xor.slice(at, at + guess.length));
    const line = "_".repeat(at) + printable(found) + "_".repeat(room - at);
    cribResult.textContent = `If message 1 has "${crib.value}" at position ${at}, message 2 reads: ${line}`;
    cribResult.className = `crib-line mono ${readable(found) ? "is-good" : "is-bad"}`;
  }

  run.addEventListener("click", () =>
    busy(run, async () => {
      failure(errorBox, null);
      const m1 = document.getElementById("reuse-m1").value;
      const m2 = document.getElementById("reuse-m2").value;
      try {
        const params = DEMO_PARAMS[state.algorithm];
        const [r1, r2] = await Promise.all([
          api.encrypt({ ...params, plaintext: m1, input_format: "text" }),
          api.encrypt({ ...params, plaintext: m2, input_format: "text" }),
        ]);
        const c1 = hexToBytes(r1.ciphertext.hex);
        const c2 = hexToBytes(r2.ciphertext.hex);
        const cx = xorBytes(c1, c2);
        const px = xorBytes(encoder.encode(m1), encoder.encode(m2));
        attack = { xor: cx, m1: encoder.encode(m1) };
        rows(table, [
          ["C₁ (sent)", bytesToHex(c1)],
          ["C₂ (sent)", bytesToHex(c2)],
          ["C₁ ⊕ C₂", bytesToHex(cx), "is-key"],
          ["P₁ ⊕ P₂", bytesToHex(px), "is-key"],
        ]);
        const same = bytesToHex(cx) === bytesToHex(px);
        verdict.textContent = same
          ? "C₁ ⊕ C₂ equals P₁ ⊕ P₂ exactly. The keystream cancelled out, so the attacker now has the XOR of the two messages without ever knowing the key."
          : "Unexpected: the two rows differ.";
        full.textContent = "";
        pos.value = "0";
        result.hidden = false;
        drag();
      } catch (error) {
        failure(errorBox, error);
      }
    }),
  );

  crib.addEventListener("input", drag);
  pos.addEventListener("input", drag);
  document.getElementById("reuse-reveal").addEventListener("click", () => {
    if (!attack) return;
    const recovered = xorBytes(attack.m1, attack.xor);
    full.textContent = `Message 2 = message 1 ⊕ (C₁ ⊕ C₂) = "${printable(recovered)}"`;
    full.className = "crib-line mono is-good";
  });

  return () => {
    attack = null;
    result.hidden = true;
    failure(errorBox, null);
  };
}

// ---------------------------------------------------------------- 2. Bit flipping

function initFlip(state) {
  const run = document.getElementById("flip-run");
  const errorBox = document.getElementById("flip-error");
  const result = document.getElementById("flip-result");
  const table = document.getElementById("flip-table");
  const received = document.getElementById("flip-received");
  const verdict = document.getElementById("flip-verdict");

  run.addEventListener("click", () =>
    busy(run, async () => {
      failure(errorBox, null);
      const original = encoder.encode(document.getElementById("flip-original").value);
      const wanted = encoder.encode(document.getElementById("flip-wanted").value);
      if (!original.length || original.length !== wanted.length) {
        failure(errorBox, new Error(`Both messages must be the same length in bytes (now ${original.length} and ${wanted.length}).`));
        return;
      }
      try {
        const params = DEMO_PARAMS[state.algorithm];
        const sent = await api.encrypt({ ...params, plaintext: document.getElementById("flip-original").value, input_format: "text" });
        const cipher = hexToBytes(sent.ciphertext.hex);
        const mask = xorBytes(original, wanted);
        const forged = xorBytes(cipher, mask);
        const opened = await api.decrypt({ ...params, ciphertext: bytesToHex(forged), ciphertext_encoding: "hex" });
        rows(table, [
          ["Bank's ciphertext", bytesToHex(cipher)],
          ["Change mask (P ⊕ P′)", bytesToHex(mask), "is-key"],
          ["Forged ciphertext", bytesToHex(forged)],
        ]);
        received.textContent = `The bank's server decrypts with the real key and reads: "${opened.recovered.text ?? printable(hexToBytes(opened.recovered.hex))}"`;
        verdict.textContent =
          "The attacker never learned the key, and nothing flagged the change: flipping a ciphertext bit flips the same plaintext bit. Stream ciphers give no integrity, which is why modern systems add a message authentication code or use authenticated encryption such as AES-GCM.";
        result.hidden = false;
      } catch (error) {
        failure(errorBox, error);
      }
    }),
  );

  return () => {
    result.hidden = true;
    failure(errorBox, null);
  };
}

// -------------------------------------------------------------- 3a. RC4 output bias

function drawBias(target, data) {
  const width = 768;
  const height = 220;
  const top = 16;
  const bottom = 28;
  const left = 40;
  const plot = height - top - bottom;
  const peak = Math.max(...data.counts, data.expected) * 1.08;
  const y = (count) => top + plot - (count / peak) * plot;
  const step = (width - left - 8) / 256;
  const chart = svg("svg", { viewBox: `0 0 ${width} ${height}`, className: "bias-svg", role: "img",
    "aria-label": `Counts of each value of output byte ${data.position}. Value 0 appeared ${data.counts[0]} times; about ${Math.round(data.expected)} were expected.` });
  chart.append(svg("line", { x1: left, x2: width - 8, y1: top + plot, y2: top + plot, className: "axis" }));
  data.counts.forEach((count, value) => {
    chart.append(svg("rect", { x: left + value * step, y: y(count), width: Math.max(step - 0.6, 1), height: top + plot - y(count),
      className: value === 0 ? "bar bar-zero" : "bar" }));
  });
  chart.append(svg("line", { x1: left, x2: width - 8, y1: y(data.expected), y2: y(data.expected), className: "expected" }));
  chart.append(svg("text", { x: width - 10, y: y(data.expected) - 5, "text-anchor": "end", className: "chart-note" }, document.createTextNode(`expected ≈ ${Math.round(data.expected)}`)));
  for (const value of [0, 64, 128, 192, 255]) {
    chart.append(svg("text", { x: left + value * step + step / 2, y: height - 10, "text-anchor": "middle", className: "chart-label" }, document.createTextNode(String(value))));
  }
  chart.append(svg("text", { x: left - 6, y: y(data.counts[0]) + 4, "text-anchor": "end", className: "chart-label chart-zero" }, document.createTextNode(String(data.counts[0]))));
  target.replaceChildren(chart);
}

function initBias() {
  const run = document.getElementById("bias-run");
  const errorBox = document.getElementById("bias-error");
  const result = document.getElementById("bias-result");
  const verdict = document.getElementById("bias-verdict");

  run.addEventListener("click", () =>
    busy(run, async () => {
      failure(errorBox, null);
      try {
        const data = await api.rc4Bias({
          trials: Number(document.getElementById("bias-trials").value),
          position: Number(document.getElementById("bias-position").value),
        });
        drawBias(document.getElementById("bias-chart"), data);
        const ratio = data.zero_ratio.toFixed(2);
        verdict.textContent =
          data.position === 2
            ? `Byte 2 was 0 in ${data.zero_count} of ${data.trials.toLocaleString()} runs, ${ratio}× the ${Math.round(data.expected)} a fair generator would give. No other value went above ${data.max_other}. This is the Mantin–Shamir bias: an attacker who sees one message encrypted under many keys can recover its second byte just by counting. Biases like this broke RC4 in WEP and TLS, and RFC 7465 banned RC4 from TLS in 2015.`
            : `For byte ${data.position}, the value 0 appeared ${data.zero_count} times against about ${Math.round(data.expected)} expected (${ratio}×), within normal random variation. Now try the 2nd byte, where RC4's strongest bias is.`;
        result.hidden = false;
      } catch (error) {
        failure(errorBox, error);
      }
    }),
  );
}

// -------------------------------------------------------- 3b. A5/1 short-key search

function initBruteForce() {
  const run = document.getElementById("brute-run");
  const errorBox = document.getElementById("brute-error");
  const loading = document.getElementById("brute-loading");
  const result = document.getElementById("brute-result");
  const table = document.getElementById("brute-table");
  const received = document.getElementById("brute-received");
  const verdict = document.getElementById("brute-verdict");

  run.addEventListener("click", () =>
    busy(run, async () => {
      failure(errorBox, null);
      loading.hidden = false;
      result.hidden = true;
      try {
        const data = await api.a51BruteForce({
          unknown_bits: Number(document.getElementById("brute-bits").value),
          message: document.getElementById("brute-message").value,
        });
        rows(table, [
          ["Known plaintext", `"${data.known_plaintext}"`],
          ["Intercepted ciphertext", data.ciphertext_hex],
          ["Known keystream (32 bits)", data.known_keystream, "is-key"],
          ["Keys tried", `${data.tried.toLocaleString()} of ${data.candidates.toLocaleString()} in ${data.seconds.toFixed(2)} s`],
          ["Secret key", data.secret_key],
          ["Recovered key", `${data.recovered_key} ${data.key_matches ? "✓ match" : "✗ no match"}`, data.key_matches ? "is-good" : "is-bad"],
        ]);
        received.textContent = `With the recovered key, the attacker decrypts the whole message: "${data.recovered_message}"`;
        verdict.textContent =
          `This laptop checks about ${Math.round(data.keys_per_second).toLocaleString()} keys per second in Python. At that speed all 2⁶⁴ keys would take about ${bigNumber(data.years_full_64)} years, and 2⁵⁴ keys about ${bigNumber(data.years_54)} years. ` +
          "Real attackers are far faster: dedicated hardware and precomputed tables published around 2009–2010 made recovering A5/1 keys practical. Every extra unknown bit only doubles the work, so a 64-bit key leaves too little margin.";
        result.hidden = false;
      } catch (error) {
        failure(errorBox, error);
      } finally {
        loading.hidden = true;
      }
    }),
  );
}

export function initAttackDemos(state) {
  const resets = [initReuse(state), initFlip(state)];
  initBias();
  initBruteForce();
  const showKeys = () => {
    document.getElementById("reuse-key").textContent = DEMO_KEY_LABEL[state.algorithm];
    document.getElementById("flip-key").textContent = DEMO_KEY_LABEL[state.algorithm];
  };
  state.subscribe((change) => {
    if (change !== "algorithm") return;
    // Results for the other algorithm must not stay on screen.
    resets.forEach((reset) => reset());
    showKeys();
  });
  showKeys();
}
