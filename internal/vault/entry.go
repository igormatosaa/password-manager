package vault

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

// Limites de tamanho dos campos, em caracteres (runas). Protegem contra
// entradas acidentais ou abusivas sem restringir o uso normal do cofre.
const (
	MaxTitleLen    = 256
	MaxUsernameLen = 256
	MaxURLLen      = 2048
	MaxNotesLen    = 10000
)

// Padrões e limites dos parâmetros usados para derivar a senha da entrada.
const (
	DefaultPasswordVersion = 1
	DefaultPasswordLength  = 16
	MinPasswordLength      = 1
	MaxPasswordLength      = 256
	// MaxPasswordVersion evita estouro ao incrementar a versão (rotação).
	MaxPasswordVersion = 1<<31 - 1
)

var (
	// ErrTitleRequired indica que a entrada não tem título.
	ErrTitleRequired = errors.New("o título da entrada é obrigatório")
	// ErrFieldTooLong indica um campo acima do limite permitido.
	ErrFieldTooLong = errors.New("campo excede o tamanho máximo")
	// ErrInvalidGeneration indica parâmetros inválidos para derivar a senha.
	ErrInvalidGeneration = errors.New("parâmetros de geração de senha inválidos")
)

// Generation agrupa os parâmetros de geração/rotação da senha de uma entrada.
// A senha em si nunca é armazenada: é derivada da chave mestra em memória.
type Generation struct {
	Version int
	Length  int
	Upper   bool
	Lower   bool
	Digits  bool
	Symbols bool
}

// DefaultGeneration devolve os padrões: versão 1, comprimento 16 e todas as
// classes de caracteres habilitadas.
func DefaultGeneration() Generation {
	return Generation{
		Version: DefaultPasswordVersion,
		Length:  DefaultPasswordLength,
		Upper:   true,
		Lower:   true,
		Digits:  true,
		Symbols: true,
	}
}

func (e Entry) generation() Generation {
	return Generation{
		Version: e.Version,
		Length:  e.Length,
		Upper:   e.UseUpper,
		Lower:   e.UseLower,
		Digits:  e.UseDigits,
		Symbols: e.UseSymbols,
	}
}

func validateGeneration(g Generation) error {
	if g.Version < 1 || g.Version > MaxPasswordVersion {
		return fmt.Errorf("%w: versão %d fora do intervalo [1, %d]", ErrInvalidGeneration, g.Version, MaxPasswordVersion)
	}
	if g.Length < MinPasswordLength || g.Length > MaxPasswordLength {
		return fmt.Errorf("%w: comprimento %d fora do intervalo [%d, %d]", ErrInvalidGeneration, g.Length, MinPasswordLength, MaxPasswordLength)
	}
	classes := 0
	if g.Upper {
		classes++
	}
	if g.Lower {
		classes++
	}
	if g.Digits {
		classes++
	}
	if g.Symbols {
		classes++
	}
	if classes == 0 {
		return fmt.Errorf("%w: habilite ao menos uma classe de caracteres", ErrInvalidGeneration)
	}
	if g.Length < classes {
		return fmt.Errorf("%w: comprimento %d é menor que o número de classes habilitadas (%d)", ErrInvalidGeneration, g.Length, classes)
	}
	return nil
}

// Validate aplica as regras de uma entrada: título obrigatório (não pode ser
// só espaços), limites de tamanho dos campos e parâmetros de geração válidos.
func (e Entry) Validate() error {
	if strings.TrimSpace(e.Title) == "" {
		return ErrTitleRequired
	}

	checks := []struct {
		name  string
		value string
		max   int
	}{
		{"título", e.Title, MaxTitleLen},
		{"usuário", e.Username, MaxUsernameLen},
		{"URL", e.URL, MaxURLLen},
		{"notas", e.Notes, MaxNotesLen},
	}
	for _, c := range checks {
		if n := utf8.RuneCountInString(c.value); n > c.max {
			return fmt.Errorf("%w: %s tem %d caracteres (máximo %d)", ErrFieldTooLong, c.name, n, c.max)
		}
	}
	return validateGeneration(e.generation())
}

// NewEntry monta uma entrada com ID aleatório, título normalizado e
// timestamps preenchidos, já validada. A senha não é recebida nem armazenada:
// apenas os parâmetros de geração em g.
//
// O ID é apenas um identificador opaco: usa crypto/rand para não colidir entre
// entradas e não carrega nenhum significado.
func NewEntry(title, username string, g Generation) (Entry, error) {
	now := time.Now().UTC()
	e := Entry{
		Title:      strings.TrimSpace(title),
		Username:   username,
		Version:    g.Version,
		Length:     g.Length,
		UseUpper:   g.Upper,
		UseLower:   g.Lower,
		UseDigits:  g.Digits,
		UseSymbols: g.Symbols,
		CreatedAt:  now,
		UpdatedAt:  now,
	}
	if err := e.Validate(); err != nil {
		return Entry{}, err
	}

	id, err := newID()
	if err != nil {
		return Entry{}, err
	}
	e.ID = id
	return e, nil
}

func newID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("gerar identificador: %w", err)
	}
	return hex.EncodeToString(b), nil
}
