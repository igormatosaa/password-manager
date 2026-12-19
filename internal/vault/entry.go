package vault

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/igormatosaa/password-manager/internal/crypto"
)

// Limites de tamanho dos campos, em caracteres (runas). Protegem contra
// entradas acidentais ou abusivas sem restringir o uso normal do cofre.
const (
	MaxTitleLen    = 256
	MaxUsernameLen = 256
	MaxURLLen      = 2048
	MaxNotesLen    = 10000
)

// Padrões e limites dos parâmetros usados para gerar a senha da entrada.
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
	// ErrInvalidGeneration indica parâmetros inválidos para gerar a senha.
	ErrInvalidGeneration = errors.New("parâmetros de geração de senha inválidos")
	// ErrPasswordRequired indica uma entrada sem senha gerada.
	ErrPasswordRequired = errors.New("a senha da entrada é obrigatória")
	// ErrInvalidPassword indica uma senha que não corresponde ao comprimento
	// ou às classes de caracteres habilitadas.
	ErrInvalidPassword = errors.New("a senha da entrada não corresponde aos parâmetros de geração")
	// ErrMaxPasswordVersion indica que a rotação atingiu o limite de versões.
	ErrMaxPasswordVersion = errors.New("versão máxima de rotação atingida")
)

// Generation agrupa os parâmetros de geração/rotação da senha de uma entrada.
// A senha é aleatória (crypto/rand), gerada uma vez por entrada/rotação e
// persistida cifrada no cofre; estes parâmetros descrevem seu formato.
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

// Validate verifica se os parâmetros de geração são coerentes.
func (g Generation) Validate() error {
	return validateGeneration(g)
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

// GeneratePassword gera uma senha aleatória (crypto/rand) para os parâmetros
// de g, garantindo ao menos um caractere de cada classe habilitada.
func GeneratePassword(g Generation) (string, error) {
	if err := validateGeneration(g); err != nil {
		return "", err
	}
	return crypto.GeneratePassword(crypto.PasswordPolicy{
		Length:  g.Length,
		Lower:   g.Lower,
		Upper:   g.Upper,
		Digits:  g.Digits,
		Symbols: g.Symbols,
	})
}

func (e Entry) validateFields() error {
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
	return nil
}

func (e Entry) validatePassword() error {
	if e.Password == "" {
		return ErrPasswordRequired
	}
	if n := utf8.RuneCountInString(e.Password); n != e.Length {
		return fmt.Errorf("%w: comprimento %d, esperado %d", ErrInvalidPassword, n, e.Length)
	}
	for _, r := range e.Password {
		allowed := (e.UseLower && strings.ContainsRune(crypto.LowerChars, r)) ||
			(e.UseUpper && strings.ContainsRune(crypto.UpperChars, r)) ||
			(e.UseDigits && strings.ContainsRune(crypto.DigitChars, r)) ||
			(e.UseSymbols && strings.ContainsRune(crypto.SymbolChars, r))
		if !allowed {
			return fmt.Errorf("%w: caractere fora das classes habilitadas", ErrInvalidPassword)
		}
	}
	return nil
}

// Validate aplica as regras de uma entrada: título obrigatório (não pode ser
// só espaços), limites de tamanho dos campos, parâmetros de geração válidos e
// senha gerada coerente com comprimento/classes.
func (e Entry) Validate() error {
	if err := e.validateFields(); err != nil {
		return err
	}
	if err := validateGeneration(e.generation()); err != nil {
		return err
	}
	return e.validatePassword()
}

// NewEntry monta uma entrada com ID aleatório, título normalizado, senha
// aleatória gerada via crypto/rand e timestamps preenchidos, já validada.
//
// O ID é apenas um identificador opaco: usa crypto/rand para não colidir entre
// entradas e não carrega nenhum significado.
func NewEntry(title, username string, g Generation) (Entry, error) {
	if err := validateGeneration(g); err != nil {
		return Entry{}, err
	}
	password, err := GeneratePassword(g)
	if err != nil {
		return Entry{}, err
	}

	now := time.Now().UTC()
	e := Entry{
		Title:      strings.TrimSpace(title),
		Username:   username,
		Password:   password,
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

// RotatePassword devolve uma cópia da entrada com a versão incrementada e uma
// nova senha aleatória (crypto/rand) gerada com os parâmetros atuais de e.
// Recusa a rotação quando a versão já está no máximo.
func RotatePassword(e Entry) (Entry, error) {
	if err := e.validateFields(); err != nil {
		return Entry{}, err
	}
	if err := validateGeneration(e.generation()); err != nil {
		return Entry{}, err
	}
	if e.Version >= MaxPasswordVersion {
		return Entry{}, ErrMaxPasswordVersion
	}

	next := e
	next.Version++
	password, err := GeneratePassword(next.generation())
	if err != nil {
		return Entry{}, err
	}
	next.Password = password
	next.UpdatedAt = time.Now().UTC()
	if err := next.Validate(); err != nil {
		return Entry{}, err
	}
	return next, nil
}

func newID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("gerar identificador: %w", err)
	}
	return hex.EncodeToString(b), nil
}
