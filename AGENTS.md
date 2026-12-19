\# [AGENTS.md](http://AGENTS.md)

Diretrizes de arquitetura, segurança, estilo e fluxo de trabalho para agentes de IA neste projeto.

\## 1. Visão Geral do Projeto

\- **Objetivo:** Gerenciador de senhas local para terminal com interface gráfica em texto (TUI).

\- **Linguagem:** Go (Golang) — usar recursos idiomáticos e biblioteca padrão sempre que possível.

\- **Interface (TUI):** Ecossistema Charmbracelet (`bubbletea` para arquitetura Elm/MVU, `bubbles` para componentes como inputs/listas/tabelas, `lipgloss` para estilização).

\- **Armazenamento:** Banco de dados local **SQLite** usando driver **pure Go** ([`modernc.org/sqlite`](http://modernc.org/sqlite`)) — **sem CGO**, garantindo compilação e execução simples tanto no Windows quanto no Linux.

\## 2. Segurança e Criptografia (Regras Obrigatórias)

Este é um projeto sensível a segurança. Nenhuma conveniência pode violar estas regras:

\- **Zero criptografia caseira:** Nunca implemente algoritmos próprios. Use apenas bibliotecas padrão (`crypto/aes`, `crypto/cipher`, `crypto/rand`) e [`golang.org/x/crypto`](http://golang.org/x/crypto`).

\- **Derivação de chave (KDF):** Use **Argon2id** ([`golang.org/x/crypto/argon2`](http://golang.org/x/crypto/argon2`)) para derivar a chave mestra a partir da *master password*, com *salt* aleatório único por cofre armazenado na tabela de metadados do SQLite.

\- **Criptografia autenticada (AEAD):** Use **AES-256-GCM** ou **XChaCha20-Poly1305** com *nonce* aleatório único a cada gravação (`crypto/rand`). Nunca reutilize um *nonce*.

\- **Criptografia em repouso no SQLite:** Os dados sensíveis de cada entrada (no mínimo `password`, e preferencialmente `username`, `url` e `notes` ou o payload JSON completo da entrada) **devem ser armazenados criptografados** como `BLOB` (`nonce + ciphertext`). O arquivo `.db` nunca pode expor senhas em texto puro.

\- **Validação da senha mestra:** Armazene um token verificador criptografado na tabela `vault_meta` (ou valide via falha de autenticação AEAD) para confirmar se a *master password* está correta ao abrir o cofre.

\- **Nunca registrar segredos:** Senhas, chaves derivadas, *master password* e entradas descriptografadas **jamais** podem ir para logs, mensagens de erro, queries SQL em debug ou `stdout`/`stderr`.

\- **Geração de senhas:** Use exclusivamente `crypto/rand`, nunca `math/rand`.

\- **Limpeza de memória:** Sempre que possível, zere slices de bytes (`[]byte`) contendo a chave mestra ou senhas em texto puro ao bloquear o cofre ou encerrar o app.

\- **Clipboard:** Ao copiar uma senha para a área de transferência, limpe-a automaticamente após um curto intervalo (ex.: 15–30 segundos) se o conteúdo ainda for o mesmo.

\- **Permissões do arquivo do banco:** Ao criar o arquivo SQLite, garanta permissões restritas (`0600` em sistemas Unix) no arquivo `.db` e em seus arquivos auxiliares (`-wal`/`-shm` se WAL estiver ativo).

\- **Senhas aleatórias por entrada:** As senhas são geradas com `crypto/rand` no momento da criação da entrada (nunca de forma determinística, para que entradas com os mesmos dados recebam senhas diferentes), garantindo ao menos um caractere de cada classe habilitada, e persistidas somente cifradas no payload da entrada. A senha só é substituída por rotação explícita na edição, com confirmação do usuário e incremento de versão.

\## 3. Banco de Dados (SQLite)

\- **Driver:** [`modernc.org/sqlite`](http://modernc.org/sqlite`) (registrado como `sqlite`). Não adicione drivers que exijam CGO (como `mattn/go-sqlite3`).

\- **Queries parametrizadas:** Use exclusivamente *prepared statements* / placeholders (`?`). Nunca concatene strings do usuário em queries SQL.

\- **Integridade e concorrência:**

  \- Configure `PRAGMA foreign_keys = ON;`, `PRAGMA busy_timeout = 5000;` e `PRAGMA journal_mode = WAL;` na abertura do banco (ou `DELETE` se preferir arquivo único sem `-wal`/`-shm`).

  \- Use transações (`db.BeginTx`) para operações que alterem múltiplas tabelas ou metadados.

\- **Migrations embutidas:** Crie o schema automaticamente na inicialização (`CREATE TABLE IF NOT EXISTS ...`) e mantenha a versão do schema em `vault_meta`.

\### Schema Sugerido

\`\`\`sql

CREATE TABLE IF NOT EXISTS vault_meta (

    key   TEXT PRIMARY KEY,

    value BLOB NOT NULL

);

-- Chaves esperadas em vault_meta:

-- 'schema_version', 'kdf_salt', 'kdf_params', 'key_check' (blob cifrado para validar a senha mestra)

CREATE TABLE IF NOT EXISTS entries (

    id         TEXT PRIMARY KEY,

    title      TEXT NOT NULL,      -- ou cifrado, caso queira ocultar títulos no .db

    payload    BLOB NOT NULL,      -- AES-256-GCM(nonce + JSON com username, password, url, notes, tags)

    created\_at INTEGER NOT NULL,

    updated\_at INTEGER NOT NULL

);