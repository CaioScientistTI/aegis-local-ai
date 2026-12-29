# Guia de Acesso Remoto Seguro (PC Windows → Celular) via Tailscale

Este roteiro permite acessar sua instância privada do **Aegis Local AI** rodando 100% no seu PC Windows a partir do celular (Android ou iPhone) ou de outro notebook em qualquer lugar — **sem pagar servidor na nuvem e sem abrir portas no roteador**.

---

## Por que Tailscale (e não abrir porta no roteador)?

- **Zero porta pública exposta:** ninguém na internet consegue enxergar sua IA ou tentar força bruta.
- **Criptografia ponta a ponta (WireGuard):** apenas os dispositivos autenticados na sua conta pessoal se comunicam.
- **Gratuito para uso individual:** até 100 dispositivos pessoais na camada gratuita do Tailscale.
- **Dupla camada de segurança (Defesa em Profundidade):** além do túnel criptografado Tailscale, o Aegis exige `AEGIS_ACCESS_TOKEN` (mínimo 16 caracteres, fail-closed) sempre que `AEGIS_REMOTE_MODE=true`.

---

## Passo a passo (5 minutos)

### 1. Instalar o Tailscale
1. No **PC Windows**, baixe e instale em https://tailscale.com/download/windows e faça login.
2. No **celular (Android/iOS)**, instale o app **Tailscale** e entre com a **mesma conta**.
3. Anote o IP privado Tailscale do seu PC Windows (formato `100.x.y.z`, visível no ícone do Tailscale).

### 2. Gerar um token forte e ativar o modo remoto no `.env`
No PowerShell do Windows, gere um token aleatório seguro de 32 bytes:

```powershell
python -c "import secrets; print(secrets.token_urlsafe(32))"
```

Edite o arquivo `.env` na raiz do `aegis-local-ai`:

```env
AEGIS_HOST=0.0.0.0
AEGIS_PORT=8787
AEGIS_REMOTE_MODE=true
AEGIS_ACCESS_TOKEN=COLE_AQUI_O_TOKEN_GERADO_ACIMA
```

> **Fail-closed:** se `AEGIS_ACCESS_TOKEN` ficar vazio ou tiver menos de 16 caracteres, o Aegis recusa iniciar em modo remoto.

### 3. Liberar a porta 8787 apenas na interface Tailscale (Firewall do Windows)
No PowerShell como Administrador:

```powershell
New-NetFirewallRule -DisplayName "Aegis Local AI (Tailscale Only)" `
  -Direction Inbound -Protocol TCP -LocalPort 8787 `
  -RemoteAddress 100.64.0.0/10 -Action Allow
```

### 4. Iniciar e acessar pelo celular
1. No PC Windows, garanta que o Ollama esteja rodando e execute `scripts\start_windows.bat`.
2. No celular (com Tailscale ativo), abra no navegador:
   ```text
   http://100.X.Y.Z:8787
   ```
3. Cole seu `AEGIS_ACCESS_TOKEN` na caixa **Token de Acesso Remoto** e salve.
4. Opcional: adicione à Tela Inicial do Android/iPhone para usar como aplicativo individual!

---

## Dica para base gigante offline (PDFs, livros, repositórios)
- Coloque seus PDFs, guias OWASP, notas Markdown ou repositórios em uma pasta local (ex.: `D:\Biblioteca_Sec`) e adicione esse caminho em `AEGIS_ALLOWED_AUDIT_ROOTS` no `.env`.
- Na aba **Base Offline (RAG)**, informe o caminho da pasta e clique em **Indexar Pasta em Lote**. Arquivos já indexados são pulados automaticamente via hash SHA-256.
