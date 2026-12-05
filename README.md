# Página Protegida

Documento estático protegido com criptografia autenticada **AES-256-GCM** e derivação de chave **PBKDF2-HMAC-SHA256** (`600.000` iterações), descriptografado integralmente no navegador via Web Crypto API.

Nenhum dado em texto claro é armazenado neste repositório.

## Atualizar localmente

1. Edite `private/app.html` (ignorado pelo Git).
2. Recompile o `index.html` criptografado:
   ```bash
   python3 build.py
   ```
   *(A senha será solicitada sem exibição no terminal; opcionalmente passe `--source` e `--output`.)*
3. Faça `git add index.html && git commit -m "Atualizar painel" && git push`.
