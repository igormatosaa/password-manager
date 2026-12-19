// Package vault define o modelo de domínio do cofre: as entradas (credenciais)
// e o cofre que as agrupa.
//
// Este pacote não conhece criptografia nem disco. Ele descreve dados,
// validações e operações de CRUD em memória sobre as entradas, o que mantém as
// regras de negócio testáveis de forma isolada da TUI e do armazenamento.
package vault

import (
	"errors"
	"fmt"
	"time"
)

// CurrentVersion é a versão do formato de dados em texto plano. É gravada
// dentro do envelope cifrado para permitir migrações futuras.
const CurrentVersion = 1

// Entry é uma credencial armazenada no cofre.
//
// Os campos são serializados em JSON antes de serem cifrados; nunca vão para o
// disco em texto plano.
type Entry struct {
	ID         string    `json:"id"`
	Title      string    `json:"title"`
	Username   string    `json:"username,omitempty"`
	Password   string    `json:"password,omitempty"`
	URL        string    `json:"url,omitempty"`
	Notes      string    `json:"notes,omitempty"`
	Version    int       `json:"version"`
	Length     int       `json:"length"`
	UseUpper   bool      `json:"use_upper"`
	UseLower   bool      `json:"use_lower"`
	UseDigits  bool      `json:"use_digits"`
	UseSymbols bool      `json:"use_symbols"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

// Vault é o conteúdo do cofre já descriptografado, em memória.
type Vault struct {
	Version int     `json:"version"`
	Entries []Entry `json:"entries"`
}

// Erros sentinela do domínio. Mensagens nunca carregam o conteúdo de campos
// sensíveis (senha, notas etc.).
var (
	// ErrEntryNotFound indica que nenhuma entrada corresponde ao ID informado.
	ErrEntryNotFound = errors.New("entrada não encontrada")
	// ErrDuplicateID indica que já existe uma entrada com o ID informado.
	ErrDuplicateID = errors.New("já existe uma entrada com este ID")
	// ErrIDRequired indica uma entrada sem identificador em dados persistidos
	// ou em validação de cofre.
	ErrIDRequired = errors.New("identificador da entrada é obrigatório")
	// ErrUnsupportedVersion indica um cofre de versão desconhecida.
	ErrUnsupportedVersion = errors.New("versão do cofre não suportada")
	// ErrNilVault indica chamada em um cofre nulo.
	ErrNilVault = errors.New("cofre nulo")
)

// New cria um cofre vazio na versão atual do formato.
func New() *Vault {
	return &Vault{Version: CurrentVersion, Entries: []Entry{}}
}

// Validate valida o cofre como um todo: versão suportada, IDs presentes e
// únicos e regras de cada entrada.
func (v *Vault) Validate() error {
	if v == nil {
		return ErrNilVault
	}
	if v.Version != CurrentVersion {
		return fmt.Errorf("%w: versão %d, esperado %d", ErrUnsupportedVersion, v.Version, CurrentVersion)
	}

	seen := make(map[string]struct{}, len(v.Entries))
	for i := range v.Entries {
		e := v.Entries[i]
		if e.ID == "" {
			return fmt.Errorf("entrada %d: %w", i, ErrIDRequired)
		}
		if err := e.Validate(); err != nil {
			return fmt.Errorf("entrada %d: %w", i, err)
		}
		if _, dup := seen[e.ID]; dup {
			return fmt.Errorf("entrada %d: %w", i, ErrDuplicateID)
		}
		seen[e.ID] = struct{}{}
	}
	return nil
}

// Add valida a entrada e a insere no cofre.
//
// Se e.ID estiver vazio, um ID aleatório é gerado. Timestamps ausentes são
// preenchidos com o instante atual (UTC). A entrada é armazenada como cópia.
func (v *Vault) Add(e Entry) error {
	if v == nil {
		return ErrNilVault
	}
	if err := e.Validate(); err != nil {
		return err
	}

	if e.ID == "" {
		id, err := newID()
		if err != nil {
			return err
		}
		e.ID = id
	} else if v.indexOf(e.ID) >= 0 {
		return ErrDuplicateID
	}

	now := time.Now().UTC()
	if e.CreatedAt.IsZero() {
		e.CreatedAt = now
	}
	if e.UpdatedAt.IsZero() {
		e.UpdatedAt = now
	}

	v.Entries = append(v.Entries, e)
	return nil
}

// Update substitui a entrada com o mesmo ID da entrada informada.
//
// Preserva o CreatedAt original quando e.CreatedAt estiver zerado e sempre
// atualiza UpdatedAt para o instante atual (UTC).
func (v *Vault) Update(e Entry) error {
	if v == nil {
		return ErrNilVault
	}
	if err := e.Validate(); err != nil {
		return err
	}

	i := v.indexOf(e.ID)
	if i < 0 {
		return ErrEntryNotFound
	}

	if e.CreatedAt.IsZero() {
		e.CreatedAt = v.Entries[i].CreatedAt
	}
	e.UpdatedAt = time.Now().UTC()

	v.Entries[i] = e
	return nil
}

// Find devolve uma cópia da entrada com o ID informado.
func (v *Vault) Find(id string) (Entry, bool) {
	i := v.indexOf(id)
	if i < 0 {
		return Entry{}, false
	}
	return v.Entries[i], true
}

// Remove apaga a entrada com o ID informado.
func (v *Vault) Remove(id string) bool {
	i := v.indexOf(id)
	if i < 0 {
		return false
	}
	// Compacta o slice e zera o espaço liberado (inclusive a última posição,
	// que ficaria duplicada) para não manter dados sensíveis em memória.
	last := len(v.Entries) - 1
	copy(v.Entries[i:], v.Entries[i+1:])
	v.Entries[last] = Entry{}
	v.Entries = v.Entries[:last]
	return true
}

// Len devolve a quantidade de entradas do cofre.
func (v *Vault) Len() int {
	if v == nil {
		return 0
	}
	return len(v.Entries)
}

// List devolve uma cópia das entradas na ordem de inserção. Alterar o slice
// retornado não afeta o cofre.
func (v *Vault) List() []Entry {
	if v == nil || len(v.Entries) == 0 {
		return []Entry{}
	}
	out := make([]Entry, len(v.Entries))
	copy(out, v.Entries)
	return out
}

func (v *Vault) indexOf(id string) int {
	if v == nil || id == "" {
		return -1
	}
	for i := range v.Entries {
		if v.Entries[i].ID == id {
			return i
		}
	}
	return -1
}
