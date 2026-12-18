# pwm — gerenciador de senhas local em TUI

Gerenciador de senhas local para terminal escrito em Go. Usa Bubble Tea v2
(interface), SQLite via `modernc.org/sqlite` (pure Go, sem CGO) e criptografia
AES-256-GCM com chave derivada por Argon2id. O arquivo `.db` nunca guarda
senhas em texto plano.

As senhas das entradas **não são digitadas nem armazenadas**: cada senha é
derivada deterministicamente, sob demanda, da chave mestra + parâmetros da
entrada (título, usuário, versão, comprimento e classes de caracteres) usando
HKDF-SHA256. A mesma master password e os mesmos parâmetros reproduzem a mesma
senha; alterar qualquer parâmetro (ou rotacionar a versão) gera outra senha.

A interface é centralizada e responsiva: o conteúdo fica centralizado dentro
de uma moldura com borda que acompanha o tamanho atual do terminal (a cerca de
uma célula das bordas), redimensionando junto com a janela sem cortar ou
perder a borda.

## Compilar

Requer Go 1.27+.

```sh
# Linux / macOS
go build -o pwm ./cmd/pwm

# Windows (PowerShell)
go build -o pwm.exe ./cmd/pwm
```

## Rodar

```sh
# Linux / macOS
./pwm
go run ./cmd/pwm

# Windows (PowerShell)
.\pwm.exe
go run ./cmd/pwm
```

Por padrão o banco fica em `<UserConfigDir>/pwm/vault.db`:

- Windows: `%AppData%\pwm\vault.db`
- Linux: `~/.config/pwm/vault.db`

Para usar outro banco (útil em testes), passe `--db`:

```sh
.\pwm.exe --db .\teste.db
go run ./cmd/pwm --db .\teste.db
```

Se o arquivo ainda não existe, a TUI pede para criar a master password (com
confirmação). Se já existe, pede a master password para desbloquear.

## Atalhos da TUI

### Login / criação do cofre

| Tecla | Ação |
| --- | --- |
| `ctrl+t` | mostrar/ocultar a master password |
| `tab` / `shift+tab` | alternar entre senha e confirmação (criação) |
| `enter` | avançar / criar / desbloquear |
| `esc` / `ctrl+c` | sair (limpa a chave e fecha o banco) |

### Lista de entradas

| Tecla | Ação |
| --- | --- |
| `j` / `down`, `k` / `up` | navegar |
| `home` / `g`, `end` / `G` | primeira / última entrada |
| `pgup` / `pgdown` | página anterior / próxima |
| `/` | abrir filtro por título (digite para filtrar em tempo real) |
| `enter` no filtro | manter filtro e voltar à lista |
| `esc` no filtro | limpar filtro e voltar à lista |
| `enter` / `v` | abrir detalhes da entrada |
| `a` | adicionar nova entrada |
| `e` | editar entrada selecionada |
| `d` / `delete` | excluir (pede confirmação: `y` confirma, `n`/`esc` cancela) |
| `c` | copiar senha derivada para o clipboard (limpo automaticamente após 20s se inalterado) |
| `p` / `espaço` | mostrar/ocultar senhas derivadas |
| `R` | rotacionar senha (incrementa a versão e recalcula) |
| `r` | recarregar lista do SQLite |
| `q` / `ctrl+c` | sair (limpa a chave, fecha o banco e limpa clipboard pendente) |

### Detalhes da entrada

| Tecla | Ação |
| --- | --- |
| `j` / `k` / setas | ir para a próxima / anterior entrada |
| `p` / `espaço` | mostrar/ocultar senha derivada |
| `c` | copiar senha derivada para o clipboard |
| `R` | rotacionar senha (incrementa a versão e recalcula) |
| `e` | editar |
| `d` | excluir (com confirmação) |
| `esc` / `backspace` / `enter` | voltar à lista |
| `q` / `ctrl+c` | sair |

### Formulário (nova entrada / edição)

Campos: Título, Usuário, URL, Notas, Comprimento (1–256), Versão (>=1) e as
classes de caracteres Maiúsculas, Minúsculas, Dígitos e Símbolos. Não existe
campo de senha: a senha é derivada desses parâmetros junto com a chave mestra.
O formulário inicia com versão 1, comprimento 16 e todas as classes habilitadas.

| Tecla | Ação |
| --- | --- |
| `tab` / `shift+tab` | próximo / campo anterior |
| `espaço` / `enter` em opção | marcar/desmarcar classe de caracteres |
| `enter` em campo de texto / `ctrl+s` | salvar |
| `esc` | cancelar (limpa os campos) |

### Confirmação de exclusão

| Tecla | Ação |
| --- | --- |
| `y` | confirmar exclusão |
| `n` / `esc` | cancelar |
| `q` / `ctrl+c` | sair |

## Segurança e verificação

- Argon2id (`golang.org/x/crypto/argon2`) deriva a chave mestra com salt
  aleatório único por cofre.
- Cada senha é derivada sob demanda com HKDF-SHA256 a partir da chave mestra,
  com separação de domínio e os parâmetros da entrada (título, usuário,
  versão, comprimento e classes). A senha final nunca é gravada em disco;
  apenas os parâmetros ficam no payload cifrado.
- AES-256-GCM com nonce aleatório por gravação; o payload de cada entrada
  (formato 2, sem campo de senha) é autenticado junto com `id` e `title` (AAD).
- Payloads legados (que guardavam uma senha) são migrados ao desbloquear: a
  senha antiga é descartada, os parâmetros padrão são adotados e o payload é
  regravado cifrado. `secure_delete` está habilitado no SQLite para reduzir
  resíduos de dados removidos.
- Ao rotacionar (`R`), a versão é incrementada e a senha derivada muda; a
  versão máxima é `2147483647`. Alterar título, usuário ou parâmetros também
  muda a senha derivada.
- Senhas e chave mestra nunca são impressas em logs/mensagens de erro e são
  zeradas da memória ao bloquear/encerrar. A senha derivada é mascarada por
  padrão (`••••••••`) e só é calculada para exibição quando revelada.
- Ao sair (normalmente, por erro ou sinal), a chave é zerada e a conexão SQLite
  é fechada.
- Em sistemas Unix, o banco e arquivos auxiliares são criados com permissão
  `0600` (diretório `0700`).

Comandos de verificação:

```sh
go vet ./...
go test ./...
go build ./...
```
