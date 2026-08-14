const $ = (selector) => document.querySelector(selector);
const $$ = (selector) => [...document.querySelectorAll(selector)];

async function copyText(value) {
  if (!value) return false;

  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(value);
      return true;
    }

    const temporary = document.createElement("textarea");
    temporary.value = value;
    temporary.setAttribute("readonly", "");
    temporary.style.position = "fixed";
    temporary.style.opacity = "0";
    document.body.appendChild(temporary);
    temporary.select();
    const copied = document.execCommand("copy");
    temporary.remove();
    return copied;
  } catch {
    return false;
  }
}

function flashButton(button, successText = "Tersalin ✓") {
  const initialText = button.textContent;
  button.textContent = successText;
  window.setTimeout(() => {
    button.textContent = initialText;
  }, 1400);
}

// Tab tools
$$('[data-tool-tab]').forEach((button) => {
  button.addEventListener("click", () => {
    const selected = button.dataset.toolTab;

    $$('[data-tool-tab]').forEach((tab) => {
      const active = tab === button;
      tab.classList.toggle("active", active);
      tab.setAttribute("aria-selected", String(active));
    });

    $$('[data-tool-panel]').forEach((panel) => {
      panel.hidden = panel.dataset.toolPanel !== selected;
    });
  });
});

// Authenticator / TOTP
function extractSecret(value) {
  const trimmed = value.trim();
  if (!trimmed.startsWith("otpauth://")) return trimmed;

  try {
    return new URL(trimmed).searchParams.get("secret") || "";
  } catch {
    return "";
  }
}

function base32ToBytes(input) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const clean = input.toUpperCase().replace(/[^A-Z2-7]/g, "");
  let bits = "";
  const bytes = [];

  for (const character of clean) {
    const value = alphabet.indexOf(character);
    if (value < 0) throw new Error("Secret Base32 tidak valid.");
    bits += value.toString(2).padStart(5, "0");
  }

  for (let index = 0; index + 8 <= bits.length; index += 8) {
    bytes.push(Number.parseInt(bits.slice(index, index + 8), 2));
  }

  if (!bytes.length) throw new Error("Masukkan secret Base32 yang valid.");
  return new Uint8Array(bytes);
}

async function generateTotp(secretInput, timestamp) {
  const secret = base32ToBytes(extractSecret(secretInput));
  const counter = Math.floor(timestamp / 1000 / 30);
  const counterBytes = new Uint8Array(8);
  let value = counter;

  for (let index = 7; index >= 0; index -= 1) {
    counterBytes[index] = value & 0xff;
    value = Math.floor(value / 256);
  }

  const key = await crypto.subtle.importKey(
    "raw",
    secret,
    { name: "HMAC", hash: "SHA-1" },
    false,
    ["sign"],
  );
  const signature = new Uint8Array(
    await crypto.subtle.sign("HMAC", key, counterBytes),
  );
  const offset = signature[signature.length - 1] & 0x0f;
  const binary =
    ((signature[offset] & 0x7f) << 24) |
    ((signature[offset + 1] & 0xff) << 16) |
    ((signature[offset + 2] & 0xff) << 8) |
    (signature[offset + 3] & 0xff);

  return (binary % 1_000_000).toString().padStart(6, "0");
}

const totpSecret = $("#totp-secret");
const totpCode = $("#totp-code");
const totpSeconds = $("#totp-seconds");
const totpProgress = $("#totp-progress");
const totpError = $("#totp-error");
const copyTotpButton = $("#copy-totp");

async function updateTotp() {
  const now = Date.now();
  const seconds = 30 - (Math.floor(now / 1000) % 30);
  totpSeconds.textContent = String(seconds);
  totpProgress.style.width = `${(seconds / 30) * 100}%`;

  if (!totpSecret.value.trim()) {
    totpCode.textContent = "—— —— ——";
    copyTotpButton.disabled = true;
    totpError.hidden = true;
    return;
  }

  try {
    const code = await generateTotp(totpSecret.value, now);
    totpCode.textContent = `${code.slice(0, 3)} ${code.slice(3)}`;
    copyTotpButton.disabled = false;
    totpError.hidden = true;
  } catch (error) {
    totpCode.textContent = "—— —— ——";
    copyTotpButton.disabled = true;
    totpError.textContent = error.message || "Secret tidak dapat diproses.";
    totpError.hidden = false;
  }
}

totpSecret.addEventListener("input", updateTotp);
copyTotpButton.addEventListener("click", async () => {
  if (await copyText(totpCode.textContent.replace(/\s/g, ""))) {
    flashButton(copyTotpButton);
  }
});
updateTotp();
window.setInterval(updateTotp, 1000);

// Duplicate remover
const duplicateInput = $("#duplicate-input");
const duplicateOutput = $("#duplicate-output");
const removeDuplicateButton = $("#remove-duplicate");
const copyDuplicateButton = $("#copy-duplicate");

removeDuplicateButton.addEventListener("click", () => {
  const caseSensitive = $("#case-sensitive").checked;
  const removeEmpty = $("#remove-empty").checked;
  const lines = duplicateInput.value.split(/\r?\n/);
  const seen = new Set();
  const unique = lines.filter((line) => {
    const normalized = line.trim();
    if (removeEmpty && !normalized) return false;
    const key = caseSensitive ? normalized : normalized.toLocaleLowerCase("id");
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });

  duplicateOutput.value = unique.join("\n");
  copyDuplicateButton.disabled = !duplicateOutput.value;
  $("#total-lines").textContent = duplicateInput.value ? lines.length : "0";
  $("#unique-lines").textContent = duplicateOutput.value ? unique.length : "0";
  $("#removed-lines").textContent = String(
    Math.max((duplicateInput.value ? lines.length : 0) - unique.length, 0),
  );
});

copyDuplicateButton.addEventListener("click", async () => {
  if (await copyText(duplicateOutput.value)) {
    flashButton(copyDuplicateButton);
  }
});

// Temporary email via mail.tm
let emailToken = "";
let currentAddress = "";

const createEmailButton = $("#create-email");
const refreshInboxButton = $("#refresh-inbox");
const emailError = $("#email-error");

function setEmailBusy(busy, text = "Memuat…") {
  [createEmailButton, refreshInboxButton, $("#change-email")].forEach((button) => {
    button.disabled = busy;
  });
  if (busy) {
    createEmailButton.dataset.label = createEmailButton.textContent;
    createEmailButton.textContent = text;
  } else if (createEmailButton.dataset.label) {
    createEmailButton.textContent = createEmailButton.dataset.label;
    delete createEmailButton.dataset.label;
  }
}

function showEmailError(message = "") {
  emailError.textContent = message;
  emailError.hidden = !message;
}

function randomString() {
  if (crypto.randomUUID) return crypto.randomUUID().replace(/-/g, "");
  return Array.from(crypto.getRandomValues(new Uint8Array(16)), (byte) =>
    byte.toString(16).padStart(2, "0"),
  ).join("");
}

async function createTemporaryEmail() {
  setEmailBusy(true, "Sedang membuat…");
  showEmailError();
  $("#message-detail").hidden = true;

  try {
    const domainsResponse = await fetch("https://api.mail.tm/domains?page=1");
    if (!domainsResponse.ok) throw new Error("Domain email belum tersedia.");
    const domains = await domainsResponse.json();
    const domain = domains["hydra:member"]?.find((item) => item.isActive)?.domain;
    if (!domain) throw new Error("Domain email belum tersedia.");

    currentAddress = `kayfa-${randomString().slice(0, 11)}@${domain}`;
    const password = `${randomString()}Kf!8`;

    const accountResponse = await fetch("https://api.mail.tm/accounts", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ address: currentAddress, password }),
    });
    if (!accountResponse.ok) throw new Error("Gagal membuat email. Coba lagi.");

    const tokenResponse = await fetch("https://api.mail.tm/token", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ address: currentAddress, password }),
    });
    if (!tokenResponse.ok) throw new Error("Gagal membuka inbox email.");
    const tokenData = await tokenResponse.json();
    emailToken = tokenData.token;

    $("#email-address").textContent = currentAddress;
    $("#email-empty-state").hidden = true;
    $("#email-active-state").hidden = false;
    $("#message-count").textContent = "0";
    $("#inbox-list").innerHTML =
      '<p class="empty-inbox">Belum ada email. Klik “Cek inbox” setelah menggunakannya.</p>';
  } catch (error) {
    showEmailError(error.message || "Layanan email sedang tidak tersedia.");
  } finally {
    setEmailBusy(false);
  }
}

async function openMessage(message) {
  setEmailBusy(true);
  showEmailError();

  try {
    const response = await fetch(`https://api.mail.tm/messages/${message.id}`, {
      headers: { Authorization: `Bearer ${emailToken}` },
    });
    if (!response.ok) throw new Error("Isi email tidak dapat dibuka.");
    const detail = await response.json();
    $("#message-subject").textContent = detail.subject || "Tanpa subjek";
    $("#message-from").textContent = `Dari: ${detail.from?.address || "-"}`;
    $("#message-body").textContent = detail.text || detail.intro || "Tidak ada isi teks.";
    $("#message-detail").hidden = false;
  } catch (error) {
    showEmailError(error.message || "Isi email tidak dapat dibuka.");
  } finally {
    setEmailBusy(false);
  }
}

async function refreshInbox() {
  if (!emailToken) return;
  setEmailBusy(true);
  refreshInboxButton.textContent = "Memuat…";
  showEmailError();

  try {
    const response = await fetch("https://api.mail.tm/messages?page=1", {
      headers: { Authorization: `Bearer ${emailToken}` },
    });
    if (!response.ok) throw new Error("Inbox tidak dapat dimuat.");
    const data = await response.json();
    const messages = data["hydra:member"] || [];
    const inbox = $("#inbox-list");
    inbox.replaceChildren();
    $("#message-count").textContent = String(messages.length);

    if (!messages.length) {
      const empty = document.createElement("p");
      empty.className = "empty-inbox";
      empty.textContent = "Belum ada email. Coba cek lagi beberapa saat lagi.";
      inbox.appendChild(empty);
    } else {
      messages.forEach((message) => {
        const button = document.createElement("button");
        const subject = document.createElement("strong");
        const preview = document.createElement("span");
        button.className = "message-button";
        button.type = "button";
        subject.textContent = message.subject || "Tanpa subjek";
        preview.textContent = `${message.from?.name || message.from?.address || "Pengirim"} · ${message.intro || ""}`;
        button.append(subject, preview);
        button.addEventListener("click", () => openMessage(message));
        inbox.appendChild(button);
      });
    }
  } catch (error) {
    showEmailError(error.message || "Inbox tidak dapat dimuat.");
  } finally {
    setEmailBusy(false);
    refreshInboxButton.textContent = "Cek inbox";
  }
}

createEmailButton.addEventListener("click", createTemporaryEmail);
$("#change-email").addEventListener("click", createTemporaryEmail);
refreshInboxButton.addEventListener("click", refreshInbox);
$("#copy-email").addEventListener("click", async (event) => {
  if (await copyText(currentAddress)) flashButton(event.currentTarget);
});

// Downloader handoff (Cobalt's public API is intentionally not used here.)
$("#open-cobalt").addEventListener("click", () => {
  const input = $("#downloader-url");
  const error = $("#downloader-error");
  const value = input.value.trim();

  try {
    const source = new URL(value);
    if (!/^https?:$/.test(source.protocol)) throw new Error();
    error.hidden = true;
    window.open(`https://cobalt.tools/#${encodeURIComponent(source.href)}`, "_blank", "noopener");
  } catch {
    error.textContent = "Masukkan link http atau https yang valid.";
    error.hidden = false;
  }
});

// Refund calculator
const rupiah = new Intl.NumberFormat("id-ID", {
  style: "currency",
  currency: "IDR",
  maximumFractionDigits: 0,
});

function formatRupiah(value) {
  return rupiah.format(Number.isFinite(value) ? value : 0);
}

function calculateRefund() {
  const price = Math.max(Number($("#refund-price").value) || 0, 0);
  const duration = Math.max(Number($("#refund-duration").value) || 0, 1);
  const remaining = Math.min(
    Math.max(Number($("#refund-remaining").value) || 0, 0),
    duration,
  );
  const fee = Math.min(Math.max(Number($("#refund-fee").value) || 0.1, 0.1), 1);
  const gross = price * (remaining / duration);
  const refund = gross * fee;

  $("#refund-result").textContent = formatRupiah(refund);
  $("#refund-detail").textContent =
    `${formatRupiah(price)} × ${remaining} hari ÷ ${duration} hari × ${fee.toFixed(1)} service fee`;
  $("#refund-per-day").textContent = formatRupiah(price / duration);
  $("#refund-gross").textContent = formatRupiah(gross);
  $("#refund-percent").textContent = `${fee.toFixed(1)}×`;
  $("#refund-fee-value").textContent = `${fee.toFixed(1)}×`;
}

[
  "#refund-price",
  "#refund-duration",
  "#refund-remaining",
  "#refund-fee",
].forEach((selector) => $(selector).addEventListener("input", calculateRefund));
calculateRefund();

// Remaining days
function localDateValue(date) {
  const offset = date.getTimezoneOffset();
  return new Date(date.getTime() - offset * 60_000).toISOString().slice(0, 10);
}

function calculateDays() {
  const startDate = new Date(`${$("#start-date").value}T00:00:00`);
  const issueDate = new Date(`${$("#issue-date").value}T00:00:00`);
  const totalDuration = Number($("#days-duration").value);
  const dayMs = 86_400_000;
  const error = $("#days-error");

  if (!$("#start-date").value || !$("#issue-date").value || totalDuration < 1) {
    error.textContent = "Isi tanggal mulai, total durasi, dan tanggal kendala/error terlebih dahulu.";
    error.hidden = false;
    return;
  }
  if (issueDate < startDate) {
    error.textContent = "Tanggal kendala/error tidak boleh sebelum tanggal mulai.";
    error.hidden = false;
    return;
  }

  error.hidden = true;
  const elapsed = Math.floor((issueDate - startDate) / dayMs);
  const remaining = Math.max(totalDuration - elapsed, 0);
  const percent = Math.round((remaining / totalDuration) * 100);
  const endDate = new Date(startDate);
  endDate.setDate(endDate.getDate() + totalDuration);

  $("#days-label").textContent = "Hasil";
  $("#days-result").textContent = `${remaining} hari`;
  $("#days-detail").textContent = "sisa masa aktif";
  $("#days-end").textContent = new Intl.DateTimeFormat("id-ID", {
    day: "numeric",
    month: "long",
    year: "numeric",
  }).format(endDate);
  $("#days-progress").style.width = `${percent}%`;
  $("#days-remaining-percent").textContent = `${percent}% masa aktif tersisa`;
  $("#days-used").textContent = $("#start-date").value;
  $("#days-total").textContent = $("#issue-date").value;
  $("#days-percent").textContent = `${totalDuration} hari`;
}

$("#calculate-days").addEventListener("click", calculateDays);
