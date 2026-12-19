// Package storage persiste o cofre local em SQLite (driver pure Go
// modernc.org/sqlite, registrado como "sqlite", sem CGO).
//
// Layout do banco (ver AGENTS.md):
//
//	vault_meta(key TEXT PRIMARY KEY, value BLOB NOT NULL)
//	    schema_version, kdf_salt, kdf_params, key_check
//	entries(id TEXT PRIMARY KEY, title TEXT NOT NULL, payload BLOB NOT NULL,
//	        created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL)
//
// O payload de cada entrada é JSON (username, password, url, notes, version,
// length e classes de caracteres) cifrado com AES-256-GCM como nonce ||
// ciphertext || tag. A senha é gerada aleatoriamente por entrada (crypto/rand)
// e fica apenas dentro desse payload cifrado. O título fica na coluna title e
// entra como AAD junto com o id, então adulterar id/título invalida a
// autenticação do payload. O arquivo .db nunca contém senhas em texto plano.
//
// Todas as queries usam placeholders (?) e nada de valor sensível é incluído
// em mensagens de erro.
package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"

	// Driver SQLite pure Go, registrado como "sqlite". Não usar mattn/go-sqlite3 (CGO).
	_ "modernc.org/sqlite"

	"github.com/igormatosaa/password-manager/internal/crypto"
)

const (
	// AppDirName é o diretório do app dentro do diretório de configuração do
	// usuário (ex.: %AppData%\pwm no Windows, ~/.config/pwm no Linux).
	AppDirName = "pwm"
	// VaultFileName é o nome padrão do arquivo do banco do cofre.
	VaultFileName = "vault.db"
	// SchemaVersion é a versão atual do schema do banco (vault_meta.schema_version).
	SchemaVersion = 1

	dirPerm  os.FileMode = 0o700
	filePerm os.FileMode = 0o600

	busyTimeoutMS = 5000
)

// Sentinela da camada de armazenamento.
var (
	// ErrLocked indica operação que exige cofre desbloqueado.
	ErrLocked = errors.New("cofre bloqueado: desbloqueie antes de acessar as entradas")
	// ErrNotInitialized indica que o cofre ainda não tem master password definida.
	ErrNotInitialized = errors.New("cofre ainda não inicializado")
	// ErrAlreadyInitialized indica tentativa de inicializar um cofre existente.
	ErrAlreadyInitialized = errors.New("cofre já inicializado")
	// ErrInvalidPassword indica master password incorreta (falha no key_check).
	ErrInvalidPassword = errors.New("master password incorreta")
	// ErrUnsupportedSchema indica banco criado por versão mais nova do app.
	ErrUnsupportedSchema = errors.New("versão de schema do banco não suportada")
	// ErrCorruptData indica metadados ou payload inconsistente/adulterado.
	ErrCorruptData = errors.New("dados do cofre corrompidos")
)

// Store é um banco SQLite do cofre aberto. Operações com entradas exigem que o
// cofre esteja desbloqueado (Unlock/Initialize); a chave mestra derivada fica
// em memória até Lock/Close, quando o buffer é zerado.
type Store struct {
	db     *sql.DB
	path   string
	key    []byte
	salt   []byte
	params crypto.KDFParams
}

// DefaultPath devolve o caminho padrão do banco dentro do diretório de
// configuração do usuário, de forma portátil (Windows e Linux):
//
//	<os.UserConfigDir()>/pwm/vault.db
func DefaultPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("descobrir diretório de configuração do usuário: %w", err)
	}
	return filepath.Join(dir, AppDirName, VaultFileName), nil
}

// Open abre (ou cria) o banco do cofre em path, com PRAGMAs aplicados e
// migrations executadas. O cofre volta bloqueado: chame Initialize (primeiro
// uso) ou Unlock (cofre existente). Use ":memory:" para um banco em memória.
func Open(path string) (*Store, error) {
	if path == "" {
		return nil, errors.New("caminho do banco vazio")
	}

	if !isMemory(path) {
		if err := ensureDatabaseFile(path); err != nil {
			return nil, err
		}
	}

	db, err := sql.Open("sqlite", dsnFor(path))
	if err != nil {
		return nil, fmt.Errorf("abrir banco SQLite: %w", err)
	}
	// Conexão única: o app é single-user. Além de evitar disputa de escrita,
	// garante que o banco ":memory:" e os PRAGMAs de sessão sejam consistentes.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	s := &Store{db: db, path: path}
	ctx := context.Background()
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("conectar ao banco SQLite: %w", err)
	}
	if err := s.migrate(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	if !isMemory(path) {
		if err := secureDatabaseFiles(path); err != nil {
			_ = db.Close()
			return nil, err
		}
	}
	return s, nil
}

// OpenDefault abre o banco no caminho padrão (ver DefaultPath).
func OpenDefault() (*Store, error) {
	path, err := DefaultPath()
	if err != nil {
		return nil, err
	}
	return Open(path)
}

// Path devolve o caminho do banco do cofre.
func (s *Store) Path() string {
	return s.path
}

// Close zera a chave mestra em memória e fecha o banco. É seguro chamar duas
// vezes.
func (s *Store) Close() error {
	s.Lock()
	if s.db == nil {
		return nil
	}
	err := s.db.Close()
	s.db = nil
	return err
}

// dsnFor monta o DSN do modernc.org/sqlite com PRAGMAs aplicados em toda
// conexão nova: foreign_keys = ON, busy_timeout = 5000 e journal_mode = WAL.
func dsnFor(path string) string {
	q := url.Values{}
	q.Add("_pragma", "foreign_keys(1)")
	q.Add("_pragma", fmt.Sprintf("busy_timeout(%d)", busyTimeoutMS))
	q.Add("_pragma", "journal_mode(WAL)")
	// Sobrescreve conteúdo removido/substituído no arquivo, ajudando a purgar
	// payloads antigos (ex.: migração de formato) em vez de deixá-los em páginas
	// livres do SQLite.
	q.Add("_pragma", "secure_delete(1)")
	return path + "?" + q.Encode()
}

func isMemory(path string) bool {
	return path == ":memory:"
}

// ensureDatabaseFile cria diretório/arquivo do banco com permissões restritas
// ANTES de o SQLite abri-lo, para que ele não nasça com permissões largas.
func ensureDatabaseFile(path string) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, dirPerm); err != nil {
		return fmt.Errorf("criar diretório do banco: %w", err)
	}

	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, filePerm)
	if err != nil {
		return fmt.Errorf("criar arquivo do banco: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("fechar arquivo do banco: %w", err)
	}
	if err := os.Chmod(path, filePerm); err != nil {
		return fmt.Errorf("ajustar permissões do banco: %w", err)
	}
	return nil
}

// secureDatabaseFiles restringe as permissões do .db e dos arquivos auxiliares
// do SQLite (-wal, -shm, -journal), ignorando os que não existem.
func secureDatabaseFiles(path string) error {
	for _, p := range []string{path, path + "-wal", path + "-shm", path + "-journal"} {
		if err := os.Chmod(p, filePerm); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("ajustar permissões de %s: %w", filepath.Base(p), err)
		}
	}
	return nil
}
