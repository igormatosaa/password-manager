// Package vault define o modelo de domínio do cofre: as entradas (credenciais)
// e o cofre que as agrupa.
//
// Este pacote não conhece criptografia nem disco. Ele só descreve dados,
// validações e operações de CRUD sobre as entradas, o que mantém as regras de
// negócio testáveis de forma isolada da TUI e do armazenamento.
package vault

import (
	"errors"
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
	ID        string    `json:"id"`
	Title     string    `json:"title"`
	Username  string    `json:"username,omitempty"`
	Password  string    `json:"password,omitempty"`
	URL       string    `json:"url,omitempty"`
	Notes     string    `json:"notes,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// Vault é o conteúdo do cofre já descriptografado, em memória.
type Vault struct {
	Version int     `json:"version"`
	Entries []Entry `json:"entries"`
}

// New cria um cofre vazio na versão atual do formato.
func New() *Vault {
	return &Vault{Version: CurrentVersion, Entries: []Entry{}}
}

// ErrEntryNotFound indica que nenhuma entrada corresponde ao ID informado.
var ErrEntryNotFound = errors.New("entrada não encontrada")

// ErrDuplicateID indica que já existe uma entrada com o ID informado.
var ErrDuplicateID = errors.New("já existe uma entrada com este ID")

// Add valida a entrada e a insere no cofre.
func (v *Vault) Add(e Entry) error {
	if err := e.Validate(); err != nil {
		return err
	}
	if e.ID != "" && v.indexOf(e.ID) >= 0 {
		return ErrDuplicateID
	}
	v.Entries = append(v.Entries, e)
	return nil
}

// Update substitui a entrada com o mesmo ID da entrada informada.
func (v *Vault) Update(e Entry) error {
	if err := e.Validate(); err != nil {
		return err
	}
	i := v.indexOf(e.ID)
	if i < 0 {
		return ErrEntryNotFound
	}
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
	// Zera a referência antes de compactar o slice, para não manter a senha
	// viva em memória por mais tempo que o necessário.
	v.Entries[i] = Entry{}
	v.Entries = append(v.Entries[:i], v.Entries[i+1:]...)
	return true
}

// Len devolve a quantidade de entradas do cofre.
func (v *Vault) Len() int {
	return len(v.Entries)
}

func (v *Vault) indexOf(id string) int {
	if id == "" {
		return -1
	}
	for i := range v.Entries {
		if v.Entries[i].ID == id {
			return i
		}
	}
	return -1
}
