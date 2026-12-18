\# [AGENTS.md](http://AGENTS.md)

Diretrizes de arquitetura, segurança, estilo e fluxo de trabalho para agentes de IA neste projeto.

\## 1. Visão Geral do Projeto

\- **Objetivo:** Gerenciador de senhas local para terminal com interface gráfica em texto (TUI).

\- **Linguagem:** Go (Golang) — usar recursos idiomáticos e biblioteca padrão sempre que possível.

\- **Interface (TUI):** Ecossistema Charmbracelet (`bubbletea` para arquitetura Elm/MVU, `bubbles` para componentes como inputs/listas/tabelas, `lipgloss` para estilização).

\- **Armazenamento:** Cofre local criptografado (ex.: arquivo único JSON/binário cifrado ou SQLite com dados sensíveis cifrados em repouso).

\## 2. Segurança e Criptografia (Regras Obrigatórias)

Este é um projeto sensível a segurança. Nenhuma conveniência pode violar estas regras:

\- **Zero criptografia caseira:** Nunca implemente algoritmos próprios. Use apenas bibliotecas padrão (`crypto/aes`, `crypto/cipher`, `crypto/rand`) e [`golang.org/x/crypto`](http://golang.org/x/crypto`).

\- **Derivação de chave (KDF):** Use **Argon2id** ([`golang.org/x/crypto/argon2`](http://golang.org/x/crypto/argon2`)) para derivar a chave mestra a partir da *master password*, com *salt* aleatório único por cofre.

\- **Criptografia autenticada (AEAD):** Use **AES-256-GCM** ou **XChaCha20-Poly1305** com *nonce* aleatório único a cada gravação (`crypto/rand`). Nunca reutilize um *nonce*.

\- **Nunca registrar segredos:** Senhas, chaves derivadas, *master password* e entradas descriptografadas **jamais** podem ir para logs, mensagens de erro, `stdout`/`stderr` de debug ou histórico do terminal.

\- **Geração de senhas:** Use exclusivamente `crypto/rand`, nunca `math/rand`.

\- **Limpeza de memória:** Sempre que possível, zere slices de bytes (`[]byte`) contendo a chave mestra ou senhas em texto puro ao bloquear o cofre ou encerrar o app.

\- **Clipboard:** Ao copiar uma senha para a área de transferência, limpe-a automaticamente após um curto intervalo (ex.: 15–30 segundos) se o conteúdo ainda for o mesmo.

\- **Escrita atômica do cofre:** Ao salvar alterações, escreva primeiro em um arquivo temporário no mesmo diretório, faça `Sync()`, ajuste permissões para `0600` e renomeie atomicamente (`os.Rename`) para evitar corrupção do cofre.

\## 3. Estrutura de Diretórios

Mantenha a separação clara entre regras de negócio, criptografia, armazenamento e interface (TUI):

\`\`\`text

.

├── cmd/

│   └── &lt;app&gt;/main.go         # Entrypoint mínimo (flags, inicialização do programa Bubble Tea)

├── internal/

│   ├── crypto/               # Argon2id, AES-256-GCM, geração de senhas (crypto/rand)

│   ├── vault/                # Modelo de domínio (Entry, Vault), validação e CRUD

│   ├── storage/              # Leitura/escrita atômica do arquivo criptografado e permissões

│   └── ui/                   # Modelos Bubble Tea, Views, estilos Lipgloss, keybindings

├── go.mod

├── go.sum

└── [AGENTS.md](http://AGENTS.md)