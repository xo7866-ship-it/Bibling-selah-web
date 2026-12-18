"use strict";

const screen = document.querySelector("#lock-screen");
const form = document.querySelector("#lock-form");
const controls = document.querySelector("#lock-controls");
const input = document.querySelector("#library-password");
const button = document.querySelector("#unlock");
const status = document.querySelector("#lock-status");
const authEndpoint = document.querySelector('meta[name="selah-auth"]')?.content;
const encoder = new TextEncoder();
const bytes = (encoded) => Uint8Array.from(atob(encoded), (c) => c.charCodeAt(0));
const aad = (volume) => encoder.encode(`bibling-selah/1/${volume}`);
const appPath = new URL(document.baseURI).pathname;
const tabKeyName = `bibling-selah:${appPath}:${authEndpoint}:key`;
const narrationKey = `bibling-selah:${appPath}:${authEndpoint}:narration`;
let narrationAuth;
let lastNarrationCheck = 0;
const appleMobile = /\b(iPhone|iPad|iPod)\b/.test(navigator.userAgent) ||
  (navigator.platform === "MacIntel" && navigator.maxTouchPoints > 1);
const sessionCookie = "__Secure-selah-session=";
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

const importLibraryKey = (encoded) =>
  crypto.subtle.importKey("raw", bytes(encoded), "AES-GCM", false, ["decrypt"]);

function rememberTabKey(value) {
  try {
    if (value) sessionStorage.setItem(tabKeyName, value);
    else sessionStorage.removeItem(tabKeyName);
  } catch (_) {
    // Browser storage is optional for unlocking.
  }
}

function rememberDeviceSession(session, maxAge) {
  if (!appleMobile) return;
  try {
    document.cookie = `${sessionCookie}${session}; Path=${appPath}; Max-Age=${maxAge}; Secure; SameSite=Strict`;
  } catch (_) {
    // Browsers can disable cookies. The current tab can still open the library.
  }
}

async function libraryIndex() {
  const response = await fetch("library/index.json", {cache: "no-store"});
  if (!response.ok) throw new Error("Library index download failed");
  const index = await response.json();
  if (index.version !== 1 || index.iterations !== 600000) throw new Error("Unsupported library");
  return index;
}

const verifyLibraryKey = (index, key) =>
  decrypt(key, "check", index.check.nonce, bytes(index.check.ciphertext));

async function serverAuth(endpoint, body) {
  const response = await fetch(endpoint, {
    method: "POST",
    headers: {"Content-Type": "text/plain"},
    body,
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
  const {key: encodedKey, session, maxAge, narration} = await response.json();
  return {key: await importLibraryKey(encodedKey), encodedKey, session, maxAge, narration};
}

function rememberNarration(auth) {
  lastNarrationCheck = Date.now();
  narrationAuth = auth?.session
    ? {session: auth.session, narration: auth.narration, checkedAt: lastNarrationCheck}
    : null;
  try {
    if (narrationAuth) sessionStorage.setItem(narrationKey, JSON.stringify(narrationAuth));
    else sessionStorage.removeItem(narrationKey);
  } catch (_) {
    // The current page can use its in-memory ticket.
  }
}

function validNarration() {
  const narration = narrationAuth?.narration;
  return narration?.ticket && narration.expires > Date.now() / 1000;
}

async function refreshNarration(session = narrationAuth?.session) {
  if (!authEndpoint || !session || Date.now() - lastNarrationCheck < 300000) return;
  if (validNarration() && narrationAuth.narration.expires > Date.now() / 1000 + 300) return;
  lastNarrationCheck = Date.now();
  try {
    const renewed = await serverAuth(new URL("session", authEndpoint).href, session);
    rememberNarration(renewed);
    if (renewed?.session) rememberDeviceSession(renewed.session, renewed.maxAge);
  } catch (_) {
    // The current Bible session can continue even if ticket renewal fails.
  }
}

async function unlockLibrary(password, index) {
  if (authEndpoint) return serverAuth(authEndpoint, password);

  const passwordKey = await crypto.subtle.importKey(
    "raw", encoder.encode(password), "PBKDF2", false, ["deriveKey"]
  );
  const key = await crypto.subtle.deriveKey(
    {name: "PBKDF2", hash: "SHA-256", salt: bytes(index.salt), iterations: index.iterations},
    passwordKey, {name: "AES-GCM", length: 256}, false, ["decrypt"]
  );
  return {key};
}

async function readVolume(index, key, volume, cache) {
  if (!Object.hasOwn(index.volumes, volume)) throw new Error("Unknown volume");
  const entry = index.volumes[volume];
  const cacheUrl = new URL(`library/cache/${encodeURIComponent(volume)}`, document.baseURI).href;
  const cached = await cache?.match(cacheUrl).catch(() => null);
  if (cached && cached.headers.get("X-Selah-Nonce") === entry.nonce) {
    try {
      const encrypted = await cached.arrayBuffer();
      return await unpackVolume(key, volume, entry, encrypted);
    } catch (_) {
      // A damaged local copy can be replaced from the server.
    }
  }

  const end = entry.offset + entry.length - 1;
  const response = await fetch(`library/${entry.part}`, {
    headers: {Range: `bytes=${entry.offset}-${end}`},
  });
  if (!response.ok) throw new Error("Library download failed");
  const body = await response.arrayBuffer();
  const encrypted = response.status === 206
    ? body
    : body.slice(entry.offset, end + 1);
  const database = await unpackVolume(key, volume, entry, encrypted);
  // Cache accepts full responses. Store just the encrypted bytes for this volume.
  cache?.put(cacheUrl, new Response(encrypted, {headers: {"X-Selah-Nonce": entry.nonce}}))
    .catch(() => {});
  return database;
}

async function unpackVolume(key, volume, entry, encrypted) {
  if (encrypted.byteLength !== entry.length) throw new Error("Invalid volume length");
  const compressed = await decrypt(key, volume, entry.nonce, encrypted);
  const stream = new Blob([compressed]).stream().pipeThrough(new DecompressionStream("gzip"));
  return new Response(stream).arrayBuffer();
}

async function openVolumeCache() {
  try {
    return await globalThis.caches?.open(`bibling-selah-volumes:${appPath}`);
  } catch (_) {
    // The reader can stream from the server when browser storage is unavailable.
  }
}

async function prepareLocalNarration(entry, key) {
  if (!entry || !/^sohee-[0-9a-f]{20}\.bin$/.test(entry.part)) return;
  try {
    const response = await fetch(`library/${entry.part}`);
    if (!response.ok) return;
    const data = await decrypt(key, `sohee/${entry.book}/${entry.chapter}`,
      entry.nonce, await response.arrayBuffer());
    const headerLength = new DataView(data).getUint32(0);
    if (headerLength === 0 || headerLength + 4 >= data.byteLength) return;
    const starts = JSON.parse(new TextDecoder().decode(new Uint8Array(data, 4, headerLength)));
    const audio = new Blob([data.slice(4 + headerLength)], {type: "audio/mp4"});
    const url = URL.createObjectURL(audio);
    globalThis.selahLocalNarration = (book, chapter, verse) => {
      if (book !== entry.book || chapter !== entry.chapter) return null;
      const start = starts[verse];
      return Number.isFinite(start) && start >= 0 ? {url, start} : null;
    };
  } catch (_) {
    // A missing or damaged preview should not prevent reading the Bible.
  }
}

function startLibrary(index, key) {
  input.value = "";
  controls.hidden = true;
  status.textContent = "성경을 여는 중입니다.";
  const cache = openVolumeCache();
  globalThis.selahLockedKeys = () => Object.keys(index.volumes);
  globalThis.selahReadLockedVolume = async (volume) => readVolume(index, key, volume, await cache);
  void prepareLocalNarration(index.sohee, key);
  globalThis.selahNarrationUrl = (book, chapter, verse) => {
    if (!validNarration()) {
      void refreshNarration();
      return null;
    }
    const url = new URL(`sohee/${book}/${chapter}/${verse}`, authEndpoint);
    url.searchParams.set("ticket", narrationAuth.narration.ticket);
    return url.href;
  };
  window.addEventListener("focus", () => { void refreshNarration(); });
  window.addEventListener("flutter-first-frame", () => screen.remove(), {once: true});
  const bootstrap = document.createElement("script");
  bootstrap.src = "flutter_bootstrap.js";
  bootstrap.onerror = () => {
    status.textContent = "앱을 불러오지 못했습니다. 페이지를 새로고침해 주세요.";
  };
  document.body.append(bootstrap);
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  if (button.disabled) return;
  button.disabled = true;
  status.textContent = "비밀번호를 확인하는 중입니다.";
  let unlocked = false;
  try {
    const index = await libraryIndex();
    let unlockedKey;
    try {
      unlockedKey = await unlockLibrary(input.value, index);
    } catch (error) {
      status.textContent = error.message.startsWith("시도 횟수")
        ? error.message
        : "비밀번호를 확인하지 못했습니다. 잠시 후 다시 시도해 주세요.";
      return;
    }
    if (!unlockedKey) {
      status.textContent = "비밀번호가 맞지 않습니다. 다시 입력해 주세요.";
      input.select();
      return;
    }
    const {key, encodedKey, session, maxAge} = unlockedKey;
    try {
      await verifyLibraryKey(index, key);
    } catch (_) {
      status.textContent = authEndpoint
        ? "인증은 완료됐지만 자료를 열지 못했습니다."
        : "비밀번호가 맞지 않습니다. 다시 입력해 주세요.";
      input.select();
      return;
    }

    if (encodedKey) rememberTabKey(encodedKey);
    if (session) rememberDeviceSession(session, maxAge);
    rememberNarration(unlockedKey);
    startLibrary(index, key);
    unlocked = true;
  } catch (_) {
    status.textContent = "자료를 열 수 없습니다. 연결을 확인한 뒤 다시 시도해 주세요.";
  } finally {
    if (!unlocked) button.disabled = false;
  }
});

async function resumeLibrary() {
  if (!authEndpoint) return;
  let encodedKey;
  let session;
  try {
    encodedKey = sessionStorage.getItem(tabKeyName);
    narrationAuth = JSON.parse(sessionStorage.getItem(narrationKey) || "null");
    lastNarrationCheck = narrationAuth?.checkedAt ?? 0;
  } catch (_) {
    // Session storage can be unavailable even when cookies are enabled.
  }
  try {
    if (appleMobile) {
      session = document.cookie.split("; ")
        .find(cookie => cookie.startsWith(sessionCookie))?.slice(sessionCookie.length);
    }
  } catch (_) {
    // PIN unlock also works without cookies.
  }
  if (!encodedKey && !session) return;

  button.disabled = true;
  controls.hidden = true;
  status.textContent = "성경을 다시 여는 중입니다.";
  try {
    const index = await libraryIndex();
    if (encodedKey) {
      try {
        const key = await importLibraryKey(encodedKey);
        await verifyLibraryKey(index, key);
        startLibrary(index, key);
        void refreshNarration(narrationAuth?.session ?? session);
        return;
      } catch (_) {
        rememberTabKey(null);
        rememberNarration(null);
      }
    }
    if (session) {
      const renewed = await serverAuth(new URL("session", authEndpoint).href, session);
      if (renewed) {
        await verifyLibraryKey(index, renewed.key);
        rememberTabKey(renewed.encodedKey);
        rememberDeviceSession(renewed.session, renewed.maxAge);
        rememberNarration(renewed);
        startLibrary(index, renewed.key);
        return;
      }
      rememberDeviceSession("", 0);
    }
    status.textContent = "";
  } catch (_) {
    status.textContent = "자동으로 열지 못했습니다. 연결을 확인하고 새로고침해 주세요.";
  }
  controls.hidden = false;
  button.disabled = false;
  input.focus();
}

resumeLibrary();
