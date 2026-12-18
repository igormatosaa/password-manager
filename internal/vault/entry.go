package vault

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"strings"
	"time"
)

// ErrTitleRequired indica que a entrada não tem título.
var ErrTitleRequired = errors.New("o título da entrada é obrigatório")

// Validate aplica as regras mínimas de uma entrada.
func (e Entry) Validate() error {
	if strings.TrimSpace(e.Title) == "" {
		return ErrTitleRequired
	}
	return nil
}

// NewEntry monta uma entrada com ID aleatório e timestamps preenchidos.
//
// O ID é apenas um identificador opaco: usa crypto/rand para não colidir entre
// entradas e não carrega nenhum significado.
func NewEntry(title, username, password string) (Entry, error) {
	id, err := newID()
	if err != nil {
		return Entry{}, err
	}
	now := time.Now().UTC()
	return Entry{
		ID:        id,
		Title:     strings.TrimSpace(title),
		Username:  username,
		Password:  password,
		CreatedAt: now,
		UpdatedAt: now,
	}, nil
}

func newID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
