"use strict";

const screen = document.querySelector("#lock-screen");
const form = document.querySelector("#lock-form");
const input = document.querySelector("#library-password");
const button = document.querySelector("#unlock");
const status = document.querySelector("#lock-status");
const authEndpoint = document.querySelector('meta[name="selah-auth"]')?.content;
const encoder = new TextEncoder();
const bytes = (encoded) => Uint8Array.from(atob(encoded), (c) => c.charCodeAt(0));
const aad = (volume) => encoder.encode(`bibling-selah/1/${volume}`);
if (authEndpoint) {
  input.inputMode = "numeric";
  input.pattern = "[0-9]{4}";
  input.maxLength = 4;
}

function decrypt(key, volume, nonce, data) {
  return crypto.subtle.decrypt(
    {name: "AES-GCM", iv: bytes(nonce), additionalData: aad(volume)},
    key,
    data
  );
}

async function unlockLibrary(password, index) {
  if (authEndpoint) {
    const response = await fetch(authEndpoint, {
      method: "POST",
      headers: {"Content-Type": "text/plain"},
      body: password,
      credentials: "omit",
      cache: "no-store",
      redirect: "error",
      referrerPolicy: "no-referrer",
    });
    if (response.status === 401) return null;
    if (response.status === 429) {
      const seconds = Number(response.headers.get("Retry-After"));
      const minutes = Number.isFinite(seconds) ? Math.max(1, Math.ceil(seconds / 60)) : 1;
      throw new Error(`시도 횟수를 초과했습니다. ${minutes}분 후 다시 시도해 주세요.`);
    }
    if (!response.ok) throw new Error("인증 서버에 연결하지 못했습니다. 잠시 후 다시 시도해 주세요.");
    const {key} = await response.json();
    return crypto.subtle.importKey("raw", bytes(key), "AES-GCM", false, ["decrypt"]);
  }

  const passwordKey = await crypto.subtle.importKey(
    "raw", encoder.encode(password), "PBKDF2", false, ["deriveKey"]
  );
  return crypto.subtle.deriveKey(
    {name: "PBKDF2", hash: "SHA-256", salt: bytes(index.salt), iterations: index.iterations},
    passwordKey, {name: "AES-GCM", length: 256}, false, ["decrypt"]
  );
}

async function readVolume(index, key, volume) {
  if (!Object.hasOwn(index.volumes, volume)) throw new Error("Unknown volume");
  const entry = index.volumes[volume];
  const end = entry.offset + entry.length - 1;
  const response = await fetch(`library/${entry.part}`, {
    headers: {Range: `bytes=${entry.offset}-${end}`},
  });
  if (!response.ok) throw new Error("Library download failed");
  const body = await response.arrayBuffer();
  const encrypted = response.status === 206
    ? body
    : body.slice(entry.offset, end + 1);
  if (encrypted.byteLength !== entry.length) throw new Error("Invalid volume length");
  const compressed = await decrypt(key, volume, entry.nonce, encrypted);
  const stream = new Blob([compressed]).stream().pipeThrough(new DecompressionStream("gzip"));
  return new Response(stream).arrayBuffer();
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  if (button.disabled) return;
  button.disabled = true;
  status.textContent = "비밀번호를 확인하는 중입니다.";
  let unlocked = false;
  try {
    const response = await fetch("library/index.json", {cache: "no-store"});
    if (!response.ok) throw new Error("Library index download failed");
    const index = await response.json();
    if (index.version !== 1 || index.iterations !== 600000) throw new Error("Unsupported library");
    let key;
    try {
      key = await unlockLibrary(input.value, index);
    } catch (error) {
      status.textContent = error.message.startsWith("시도 횟수")
        ? error.message
        : "비밀번호를 확인하지 못했습니다. 잠시 후 다시 시도해 주세요.";
      return;
    }
    if (!key) {
      status.textContent = "비밀번호가 맞지 않습니다. 다시 입력해 주세요.";
      input.select();
      return;
    }
    try {
      await decrypt(key, "check", index.check.nonce, bytes(index.check.ciphertext));
    } catch (_) {
      status.textContent = authEndpoint
        ? "인증은 완료됐지만 자료를 열지 못했습니다."
        : "비밀번호가 맞지 않습니다. 다시 입력해 주세요.";
      input.select();
      return;
    }

    input.value = "";
    globalThis.selahLockedKeys = () => Object.keys(index.volumes);
    globalThis.selahReadLockedVolume = (volume) => readVolume(index, key, volume);
    window.addEventListener("flutter-first-frame", () => screen.remove(), {once: true});
    const bootstrap = document.createElement("script");
    bootstrap.src = "flutter_bootstrap.js";
    bootstrap.onerror = () => {
      status.textContent = "앱을 불러오지 못했습니다. 페이지를 새로고침해 주세요.";
    };
    document.body.append(bootstrap);
    unlocked = true;
    status.textContent = "성경을 여는 중입니다.";
  } catch (_) {
    status.textContent = "자료를 열 수 없습니다. 연결을 확인한 뒤 다시 시도해 주세요.";
  } finally {
    if (!unlocked) button.disabled = false;
  }
});
