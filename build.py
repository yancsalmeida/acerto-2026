#!/usr/bin/env python3
"""Encrypt a standalone HTML document into a zero-plaintext Web Crypto gate (index.html).

Uses PBKDF2-HMAC-SHA256 (600,000 iterations, OWASP baseline) + AES-256-GCM.
The decrypted payload is split into {title, css, body, script} so the gate injects
it cleanly into the current HTTPS document (preserving hash routing, localStorage,
clipboard permissions, CSV downloads, and window.print across mobile/desktop browsers).
"""

from __future__ import annotations

import argparse
import base64
import getpass
import json
import os
import re
import sys
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

ITERATIONS = 600_000


def parse_html_parts(html: str) -> dict[str, str]:
    title_m = re.search(r"<title>(.*?)</title>", html, flags=re.S | re.I)
    title = title_m.group(1).strip() if title_m else "Documento"

    styles = re.findall(r"<style(?:\s[^>]*)?>(.*?)</style>", html, flags=re.S | re.I)
    css = "\n".join(styles).strip()

    body_m = re.search(r"<body(?:\s[^>]*)?>(.*)</body>", html, flags=re.S | re.I)
    if not body_m:
        raise ValueError("Source HTML must contain a <body>...</body> block.")
    body_raw = body_m.group(1)

    scripts = re.findall(r"<script(?:\s[^>]*)?>(.*?)</script>", body_raw, flags=re.S | re.I)
    body_clean = re.sub(r"<script(?:\s[^>]*)?>.*?</script>", "", body_raw, flags=re.S | re.I).strip()
    script = "\n".join(s.strip() for s in scripts if s.strip())

    return {
        "title": title,
        "css": css,
        "body": body_clean,
        "script": script,
    }


def encrypt_payload(payload: dict[str, str], password: str) -> dict[str, object]:
    raw_bytes = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    # Plain UTF-8 JSON so even older mobile in-app WebViews decrypt without DecompressionStream
    salt = os.urandom(16)
    iv = os.urandom(12)
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=ITERATIONS,
    )
    key = kdf.derive(password.encode("utf-8"))
    ciphertext = AESGCM(key).encrypt(iv, raw_bytes, None)

    return {
        "v": 1,
        "kdf": "PBKDF2-SHA256",
        "iter": ITERATIONS,
        "alg": "AES-256-GCM",
        "salt": base64.b64encode(salt).decode("ascii"),
        "iv": base64.b64encode(iv).decode("ascii"),
        "ct": base64.b64encode(ciphertext).decode("ascii"),
    }


GATE_TEMPLATE = r"""<!DOCTYPE html>
<html lang="pt-BR">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <meta name="robots" content="noindex, nofollow, noarchive, nosnippet" />
  <meta name="referrer" content="no-referrer" />
  <title>Acesso Protegido</title>
  <style id="gate-style">
    :root {
      color-scheme: light dark;
      --g-bg: #f1f5f9;
      --g-card: #ffffff;
      --g-fg: #0f172a;
      --g-muted: #64748b;
      --g-border: #e2e8f0;
      --g-input: #f8fafc;
      --g-accent: #1e293b;
      --g-accent-fg: #ffffff;
      --g-accent-hover: #0f172a;
      --g-err-bg: #fef2f2;
      --g-err-fg: #b91c1c;
      --g-err-border: #fecaca;
      --g-ring: rgba(79, 70, 229, 0.28);
      --g-shadow: 0 20px 45px -18px rgba(15, 23, 42, 0.16);
    }
    @media (prefers-color-scheme: dark) {
      :root {
        --g-bg: #0b1120;
        --g-card: #111827;
        --g-fg: #f1f5f9;
        --g-muted: #94a3b8;
        --g-border: #1f2937;
        --g-input: #0f172a;
        --g-accent: #e2e8f0;
        --g-accent-fg: #0f172a;
        --g-accent-hover: #ffffff;
        --g-err-bg: rgba(185, 28, 28, 0.16);
        --g-err-fg: #fca5a5;
        --g-err-border: rgba(248, 113, 113, 0.35);
        --g-ring: rgba(129, 140, 248, 0.32);
        --g-shadow: 0 24px 50px -18px rgba(0, 0, 0, 0.6);
      }
    }
    * { box-sizing: border-box; }
    html, body {
      margin: 0;
      padding: 0;
      min-height: 100%;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, "Helvetica Neue", Arial, sans-serif;
      background: var(--g-bg);
      color: var(--g-fg);
      -webkit-font-smoothing: antialiased;
    }
    .gate-wrap {
      min-height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 24px 16px;
    }
    .gate-card {
      width: 100%;
      max-width: 410px;
      background: var(--g-card);
      border: 1px solid var(--g-border);
      border-radius: 20px;
      padding: 32px 28px;
      box-shadow: var(--g-shadow);
    }
    .gate-icon {
      width: 48px;
      height: 48px;
      border-radius: 14px;
      background: var(--g-input);
      border: 1px solid var(--g-border);
      display: flex;
      align-items: center;
      justify-content: center;
      margin-bottom: 18px;
      color: var(--g-fg);
    }
    h1 {
      margin: 0 0 6px;
      font-size: 1.35rem;
      font-weight: 700;
      letter-spacing: -0.02em;
    }
    .gate-sub {
      margin: 0 0 22px;
      font-size: 0.9rem;
      line-height: 1.5;
      color: var(--g-muted);
    }
    label.field-label {
      display: block;
      font-size: 0.8rem;
      font-weight: 600;
      color: var(--g-muted);
      margin-bottom: 6px;
    }
    .pw-row {
      position: relative;
      display: flex;
      align-items: center;
    }
    .pw-row input {
      width: 100%;
      padding: 12px 46px 12px 14px;
      font-size: 1rem;
      border-radius: 12px;
      border: 1px solid var(--g-border);
      background: var(--g-input);
      color: var(--g-fg);
      outline: none;
      transition: border-color 0.15s, box-shadow 0.15s;
    }
    .pw-row input:focus {
      border-color: #6366f1;
      box-shadow: 0 0 0 3px var(--g-ring);
    }
    .toggle-btn {
      position: absolute;
      right: 8px;
      border: none;
      background: transparent;
      color: var(--g-muted);
      cursor: pointer;
      padding: 6px 8px;
      border-radius: 8px;
      font-size: 0.8rem;
      font-weight: 600;
    }
    .toggle-btn:hover { color: var(--g-fg); }
    .remember {
      display: flex;
      align-items: center;
      gap: 8px;
      margin: 14px 0 18px;
      font-size: 0.85rem;
      color: var(--g-muted);
      cursor: pointer;
      user-select: none;
    }
    .remember input {
      width: 16px;
      height: 16px;
      cursor: pointer;
      accent-color: #4f46e5;
    }
    .submit-btn {
      width: 100%;
      padding: 13px 16px;
      border: none;
      border-radius: 12px;
      background: var(--g-accent);
      color: var(--g-accent-fg);
      font-size: 0.95rem;
      font-weight: 600;
      cursor: pointer;
      transition: background 0.15s, opacity 0.15s, transform 0.08s;
    }
    .submit-btn:hover { background: var(--g-accent-hover); }
    .submit-btn:active { transform: scale(0.99); }
    .submit-btn:disabled { opacity: 0.65; cursor: wait; }
    .err {
      display: none;
      margin-top: 14px;
      padding: 10px 12px;
      border-radius: 10px;
      background: var(--g-err-bg);
      color: var(--g-err-fg);
      border: 1px solid var(--g-err-border);
      font-size: 0.84rem;
      line-height: 1.4;
    }
    .err.show { display: block; }
    .foot {
      margin-top: 20px;
      padding-top: 14px;
      border-top: 1px solid var(--g-border);
      font-size: 0.76rem;
      color: var(--g-muted);
      text-align: center;
      line-height: 1.45;
    }
  </style>
</head>
<body>
  <main class="gate-wrap">
    <section class="gate-card" aria-labelledby="gateTitle">
      <div class="gate-icon" aria-hidden="true">
        <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
          <rect x="3" y="11" width="18" height="11" rx="2" ry="2"></rect>
          <path d="M7 11V7a5 5 0 0 1 10 0v4"></path>
        </svg>
      </div>
      <h1 id="gateTitle">Acesso protegido</h1>
      <p class="gate-sub">Digite a senha compartilhada para abrir o painel. Tudo é descriptografado localmente no seu navegador.</p>
      <form id="unlockForm" autocomplete="off">
        <label class="field-label" for="pwInput">Senha de acesso</label>
        <div class="pw-row">
          <input id="pwInput" type="password" placeholder="Digite a senha" required autofocus autocomplete="current-password" spellcheck="false" autocapitalize="none" />
          <button type="button" id="togglePw" class="toggle-btn" aria-label="Mostrar ou ocultar senha">Ver</button>
        </div>
        <label class="remember">
          <input id="rememberMe" type="checkbox" />
          <span>Manter desbloqueado neste navegador</span>
        </label>
        <button type="submit" id="unlockBtn" class="submit-btn">Abrir painel</button>
        <div id="errBox" class="err" role="alert"></div>
      </form>
      <div class="foot">Criptografia AES-256-GCM · PBKDF2-SHA256</div>
    </section>
  </main>

  <script id="enc-data" type="application/json">__ENCRYPTED_JSON__</script>
  <script>
    (function () {
      const STORAGE_KEY = "protected_doc_key_v1";
      const enc = JSON.parse(document.getElementById("enc-data").textContent);

      const form = document.getElementById("unlockForm");
      const pwInput = document.getElementById("pwInput");
      const togglePw = document.getElementById("togglePw");
      const rememberMe = document.getElementById("rememberMe");
      const unlockBtn = document.getElementById("unlockBtn");
      const errBox = document.getElementById("errBox");

      function b64ToBytes(b64) {
        const bin = atob(b64);
        const out = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
        return out;
      }

      function bytesToB64(bytes) {
        let bin = "";
        for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
        return btoa(bin);
      }

      function showErr(msg) {
        errBox.textContent = msg;
        errBox.classList.add("show");
      }

      function clearErr() {
        errBox.textContent = "";
        errBox.classList.remove("show");
      }

      togglePw.addEventListener("click", function () {
        const isPw = pwInput.type === "password";
        pwInput.type = isPw ? "text" : "password";
        togglePw.textContent = isPw ? "Ocultar" : "Ver";
        pwInput.focus();
      });

      async function deriveRawKey(password) {
        const encText = new TextEncoder().encode(password);
        const keyMaterial = await crypto.subtle.importKey(
          "raw", encText, "PBKDF2", false, ["deriveBits"]
        );
        const bits = await crypto.subtle.deriveBits(
          {
            name: "PBKDF2",
            salt: b64ToBytes(enc.salt),
            iterations: enc.iter,
            hash: "SHA-256"
          },
          keyMaterial,
          256
        );
        return new Uint8Array(bits);
      }

      async function decryptWithRawKey(rawKeyBytes) {
        const aesKey = await crypto.subtle.importKey(
          "raw", rawKeyBytes, { name: "AES-GCM" }, false, ["decrypt"]
        );
        const plainBuf = await crypto.subtle.decrypt(
          { name: "AES-GCM", iv: b64ToBytes(enc.iv) },
          aesKey,
          b64ToBytes(enc.ct)
        );
        const jsonStr = new TextDecoder("utf-8").decode(plainBuf);
        return JSON.parse(jsonStr);
      }

      function mountApp(payload) {
        window.__PROTECTED_GATE__ = {
          lock: function () {
            try { localStorage.removeItem(STORAGE_KEY); } catch (_) {}
            try { sessionStorage.removeItem(STORAGE_KEY); } catch (_) {}
            window.location.reload();
          }
        };

        document.title = payload.title || "Painel";
        const gateStyle = document.getElementById("gate-style");
        if (gateStyle) gateStyle.remove();

        const appStyle = document.createElement("style");
        appStyle.id = "app-style";
        appStyle.textContent = payload.css || "";
        document.head.appendChild(appStyle);

        document.body.innerHTML = payload.body || "";

        if (payload.script) {
          const s = document.createElement("script");
          s.textContent = payload.script;
          document.body.appendChild(s);
        }
      }

      async function tryStoredKey() {
        if (!window.crypto || !window.crypto.subtle) {
          showErr("Seu navegador não liberou a API de criptografia (verifique se o endereço começa com https://).");
          unlockBtn.disabled = true;
          return;
        }
        let saved = null;
        try {
          saved = sessionStorage.getItem(STORAGE_KEY) || localStorage.getItem(STORAGE_KEY);
        } catch (_) {}
        if (!saved) return;
        try {
          unlockBtn.disabled = true;
          unlockBtn.textContent = "Abrindo...";
          const payload = await decryptWithRawKey(b64ToBytes(saved));
          mountApp(payload);
        } catch (_) {
          try { localStorage.removeItem(STORAGE_KEY); } catch (_) {}
          try { sessionStorage.removeItem(STORAGE_KEY); } catch (_) {}
          unlockBtn.disabled = false;
          unlockBtn.textContent = "Abrir painel";
        }
      }

      form.addEventListener("submit", async function (e) {
        e.preventDefault();
        clearErr();
        const pw = pwInput.value.trim();
        if (!pw) {
          showErr("Digite a senha para continuar.");
          return;
        }
        if (!window.crypto || !window.crypto.subtle) {
          showErr("Abra esta página via HTTPS (ou localhost) para descriptografar.");
          return;
        }
        unlockBtn.disabled = true;
        unlockBtn.textContent = "Verificando...";
        try {
          // Small yield so button state renders cleanly on mobile
          await new Promise(r => setTimeout(r, 20));
          const rawKey = await deriveRawKey(pw);
          const payload = await decryptWithRawKey(rawKey);
          const b64Key = bytesToB64(rawKey);
          try {
            if (rememberMe.checked) {
              localStorage.setItem(STORAGE_KEY, b64Key);
            } else {
              sessionStorage.setItem(STORAGE_KEY, b64Key);
            }
          } catch (_) {}
          mountApp(payload);
        } catch (_) {
          showErr("Senha incorreta. Confira letras minúsculas, números e hífens e tente novamente.");
          unlockBtn.disabled = false;
          unlockBtn.textContent = "Abrir painel";
          pwInput.select();
        }
      });

      tryStoredKey();
    })();
  </script>
</body>
</html>
"""


def main() -> int:
    parser = argparse.ArgumentParser(description="Build encrypted static index.html.")
    parser.add_argument("--source", default="private/app.html", help="Path to plaintext source HTML")
    parser.add_argument("--output", default="index.html", help="Path to output encrypted HTML")
    parser.add_argument("--password-env", default="", help="Optional env var name holding password")
    args = parser.parse_args()

    src = Path(args.source)
    out = Path(args.output)
    if not src.is_file():
        print(f"Erro: arquivo fonte não encontrado: {src}", file=sys.stderr)
        return 1

    if args.password_env:
        pw = os.environ.get(args.password_env, "").strip()
        if not pw:
            print(f"Erro: variável de ambiente {args.password_env} vazia.", file=sys.stderr)
            return 1
    else:
        pw = getpass.getpass("Senha de proteção: ").strip()
        pw2 = getpass.getpass("Confirme a senha: ").strip()
        if not pw or pw != pw2:
            print("Erro: senha vazia ou não confere.", file=sys.stderr)
            return 1

    html = src.read_text(encoding="utf-8")
    parts = parse_html_parts(html)
    enc = encrypt_payload(parts, pw)
    enc_json = json.dumps(enc, separators=(",", ":"))
    rendered = GATE_TEMPLATE.replace("__ENCRYPTED_JSON__", enc_json)
    out.write_text(rendered, encoding="utf-8")
    print(f"OK: {out} gerado ({len(rendered):,} bytes, PBKDF2 {ITERATIONS:,} iter, AES-256-GCM).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
