// Learn Your Algorithms: miniature RC4 and A5/1 walkthroughs. Every step comes from the
// Python teaching functions, which use the same rules as the real ciphers at a smaller size.

import { api } from "./api.js";
import { clear, el, randomBelow } from "./dom.js";
import { initAttackDemos } from "./attack_demos.js";

// A tiny stepper: position -1 is the starting screen, and each later position is one step.
function stepper(prefix, render) {
  const prev = document.getElementById(`${prefix}-prev`);
  const next = document.getElementById(`${prefix}-next`);
  const counter = document.getElementById(`${prefix}-counter`);
  let position = -1;
  let total = 0;

  function show() {
    prev.disabled = position < 0;
    next.disabled = position >= total - 1;
    counter.textContent = position < 0 ? `Start · ${total} steps` : `Step ${position + 1} / ${total}`;
    render(position);
  }

  prev.addEventListener("click", () => {
    if (position >= 0) {
      position -= 1;
      show();
    }
  });
  next.addEventListener("click", () => {
    if (position < total - 1) {
      position += 1;
      show();
    }
  });

  return {
    reset(count) {
      total = count;
      position = -1;
      show();
    },
    get position() {
      return position;
    },
  };
}

function showError(box, error) {
  box.textContent = error ? error.message : "";
  box.hidden = !error;
}

// ----------------------------------------------------------------------- RC4 in miniature

function initRc4Teaching() {
  const keyInput = document.getElementById("teach-rc4-key");
  const errorBox = document.getElementById("teach-rc4-error");
  const phase = document.getElementById("teach-rc4-phase");
  const array = document.getElementById("teach-rc4-array");
  const equation = document.getElementById("teach-rc4-equation");
  const explain = document.getElementById("teach-rc4-explain");
  const output = document.getElementById("teach-rc4-output");
  let data = null;

  const controls = stepper("teach-rc4", (position) => {
    if (!data) return;
    const ksaCount = data.steps.length;
    const inKsa = position >= 0 && position < ksaCount;
    const prgaIndex = position - ksaCount;
    const step = position < 0 ? null : inKsa ? data.steps[position] : data.prga[prgaIndex];
    const values = step ? step.S : data.initial;

    clear(array);
    values.forEach((value, index) => {
      const cell = el(
        "div",
        { className: "toy-cell" },
        el("span", { className: "cell-index", text: String(index) }),
        el("span", { className: "cell-value mono", text: String(value) }),
      );
      if (step && index === step.i) cell.classList.add("cell-i");
      if (step && index === step.j) cell.classList.add("cell-j");
      if (step && !inKsa && index === step.t) cell.classList.add("cell-t");
      array.append(cell);
    });

    const produced = position < ksaCount ? [] : data.keystream.slice(0, prgaIndex + 1);
    if (position < 0) {
      phase.textContent = "Start";
      equation.textContent = `S = [${data.initial.join(", ")}]   key = [${data.key.join(", ")}]`;
      explain.textContent = "The boxes start in order, 0 to 7. Press Next to let the key shuffle them. Teal marks i and plum marks j.";
    } else if (inKsa) {
      phase.textContent = `Phase 1 · Shuffle with the key (KSA) · ${position + 1} of ${ksaCount}`;
      equation.textContent = step.equation;
      explain.textContent = step.explanation;
    } else {
      phase.textContent = `Phase 2 · Make the keystream (PRGA) · ${prgaIndex + 1} of ${data.prga.length}`;
      equation.textContent = step.equation;
      explain.textContent = step.explanation;
    }
    output.textContent = produced.length
      ? `Keystream so far: ${produced.join(", ")}. Real RC4 makes bytes the same way, and XORs each one with a message byte.`
      : position === ksaCount - 1
        ? `Shuffled: [${data.shuffled.join(", ")}]. Every number is still here once. The order now depends on the key.`
        : "";
  });

  async function load() {
    showError(errorBox, null);
    try {
      data = await api.simplifiedRc4({ key: keyInput.value.split(/[\s,]+/).filter(Boolean) });
      controls.reset(data.steps.length + data.prga.length);
    } catch (error) {
      showError(errorBox, error);
    }
  }

  document.getElementById("teach-rc4-build").addEventListener("click", load);
  keyInput.addEventListener("keydown", (event) => {
    if (event.key === "Enter") load();
  });
  return { load, loaded: () => data !== null };
}

// ---------------------------------------------------------------------- A5/1 in miniature

function bitRow(spec, value, options) {
  const row = el("div", { className: `toy-register reg-tone-${options.index + 1}${options.moved === false ? " is-still" : ""}` });
  row.append(el("span", { className: "toy-register-name", text: spec.name }));
  const cells = el("div", { className: "toy-bits" });
  for (let bit = spec.length - 1; bit >= 0; bit -= 1) {
    const on = (value >> bit) & 1;
    const classes = ["tbit", on ? "on" : ""];
    if (spec.taps.includes(bit)) classes.push("is-tap");
    if (bit === spec.clock_bit) classes.push("is-clock");
    if (bit === spec.output_bit) classes.push("is-output");
    const label = `${spec.name} bit ${bit}: ${on}`;
    const cell = options.editable
      ? el("button", { type: "button", className: classes.join(" "), text: String(on), "aria-label": `${label}. Click to flip.`, onclick: () => options.onFlip(bit) })
      : el("span", { className: classes.join(" "), text: String(on), title: label });
    cells.append(el("span", { className: "tbit-wrap" }, cell, el("span", { className: "tbit-index", text: String(bit) })));
  }
  row.append(cells);
  if (options.status) row.append(el("span", { className: "toy-register-status", text: options.status }));
  return row;
}

function initA51Teaching() {
  const letterInput = document.getElementById("teach-a51-letter");
  const errorBox = document.getElementById("teach-a51-error");
  const phase = document.getElementById("teach-a51-phase");
  const registers = document.getElementById("teach-a51-registers");
  const chips = document.getElementById("teach-a51-chips");
  const explain = document.getElementById("teach-a51-explain");
  const output = document.getElementById("teach-a51-output");
  let data = null;
  let start = null;

  const chip = (label, value, className = "") =>
    el("div", { className: `bit-chip ${className}` }, el("span", { className: "bit-chip-label", text: label }), el("span", { className: "bit-chip-value mono", text: String(value) }));

  function xorRows(count) {
    const key = data.keystream.slice(0, count).join("").padEnd(8, "·");
    const rows = [["Letter", `${data.plaintext_bits}  '${data.letter}'`], ["Keystream", key]];
    if (count === 8) rows.push(["Ciphertext", `${data.ciphertext_bits}  0x${data.ciphertext_hex}`]);
    return el("div", { className: "xor-table" }, ...rows.map(([label, value]) => el("div", { className: "xor-row" }, el("span", { text: label }), el("span", { text: value }))));
  }

  const controls = stepper("teach-a51", (position) => {
    if (!data) return;
    const cycles = data.steps.length;
    const step = position >= 0 && position < cycles ? data.steps[position] : null;
    const values = position < 0 ? start : position >= cycles ? data.steps[cycles - 1].after : step.after;
    clear(registers);
    clear(chips);
    data.registers.forEach((spec, index) => {
      registers.append(
        bitRow(spec, values[index], {
          index,
          editable: position < 0,
          moved: step ? step.moved[index] : undefined,
          status: step ? (step.moved[index] ? "shifted" : "stayed") : "",
          onFlip: (bit) => {
            start[index] ^= 1 << bit;
            load();
          },
        }),
      );
    });

    if (position < 0) {
      phase.textContent = "Start · click bits to change them";
      explain.textContent = "Bold black outlines mark each register's clocking bit, blue outlines the taps that make the new bit, and green the output bit. Press Next to run the first clock cycle.";
      output.replaceChildren(xorRows(0));
    } else if (step) {
      phase.textContent = `Clock cycle ${position + 1} of ${cycles}`;
      data.registers.forEach((spec, index) => chips.append(chip(`${spec.name} clock bit`, step.clock_bits[index], `reg-tone-${index + 1}`)));
      chips.append(chip("Majority", step.majority, "majority"), chip("Keystream bit", step.keystream_bit, "keystream"));
      const feedback = step.feedback.map((item) => `${item.register} new bit = ${item.taps.map((tap) => tap.value).join(" ⊕ ")} = ${item.result}`).join("; ");
      explain.textContent = `${step.explanation} ${feedback ? `Feedback: ${feedback}.` : ""}`;
      output.replaceChildren(xorRows(position + 1));
    } else {
      phase.textContent = "Encrypt the letter";
      explain.textContent = `The eight keystream bits are XORed with the letter's eight bits. '${data.letter}' becomes 0x${data.ciphertext_hex}. Decrypting XORs the same keystream again and gives '${data.letter}' back.`;
      output.replaceChildren(xorRows(8));
    }
  });

  async function load() {
    showError(errorBox, null);
    try {
      const response = await api.simplifiedA51({ registers: start ?? undefined, letter: letterInput.value || "A" });
      data = response;
      start = [...response.initial];
      controls.reset(response.steps.length + 1);
    } catch (error) {
      showError(errorBox, error);
    }
  }

  document.getElementById("teach-a51-random").addEventListener("click", () => {
    // Avoid an all-zero register, which would never change.
    start = [31, 63, 127].map((mask) => 1 + randomBelow(mask));
    load();
  });
  letterInput.addEventListener("change", load);
  return { load, loaded: () => data !== null };
}

export function initLearnMode(state) {
  const rc4 = initRc4Teaching();
  const a51 = initA51Teaching();

  // Load the demo for the algorithm in view the first time the Learn page is shown.
  const ensureLoaded = () => {
    if (state.view !== "learn") return;
    const demo = state.algorithm === "rc4" ? rc4 : a51;
    if (!demo.loaded()) demo.load();
  };
  state.subscribe((change) => {
    if (change === "view" || change === "algorithm") ensureLoaded();
  });
  ensureLoaded();
  initAttackDemos(state);
}
