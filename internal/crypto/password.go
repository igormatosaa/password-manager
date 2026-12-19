package crypto

import (
	"crypto/rand"
	"fmt"
	"math/big"
	"strings"
)

// Conjuntos de caracteres usados pelo gerador e pelo validador de senhas.
const (
	LowerChars  = "abcdefghijklmnopqrstuvwxyz"
	UpperChars  = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	DigitChars  = "0123456789"
	SymbolChars = "!@#$%^&*()-_=+[]{};:,.?/"
)

// PasswordPolicy descreve as regras de geração de senha.
type PasswordPolicy struct {
	// Length é o comprimento total da senha em caracteres (bytes ASCII).
	Length int
	// Lower, Upper, Digits e Symbols habilitam as classes de caracteres.
	Lower   bool
	Upper   bool
	Digits  bool
	Symbols bool
}

// DefaultPolicy devolve a política padrão: 20 caracteres com todas as classes.
func DefaultPolicy() PasswordPolicy {
	return PasswordPolicy{
		Length:  20,
		Lower:   true,
		Upper:   true,
		Digits:  true,
		Symbols: true,
	}
}

// classes devolve os conjuntos de caracteres habilitados, na ordem fixa.
func (p PasswordPolicy) classes() []string {
	var sets []string
	if p.Lower {
		sets = append(sets, LowerChars)
	}
	if p.Upper {
		sets = append(sets, UpperChars)
	}
	if p.Digits {
		sets = append(sets, DigitChars)
	}
	if p.Symbols {
		sets = append(sets, SymbolChars)
	}
	return sets
}

// GeneratePassword gera uma senha aleatória segundo policy usando
// exclusivamente crypto/rand.
//
// A política precisa habilitar ao menos uma classe e Length deve ser maior ou
// igual ao número de classes habilitadas: a senha garante pelo menos um
// caractere de cada classe habilitada. A seleção de caracteres e a
// embaralhamento usam amostragem sem viés de módulo (crypto/rand.Int).
func GeneratePassword(policy PasswordPolicy) (string, error) {
	sets := policy.classes()
	if len(sets) == 0 {
		return "", fmt.Errorf("%w: nenhuma classe de caracteres habilitada", ErrInvalidPolicy)
	}
	if policy.Length < len(sets) {
		return "", fmt.Errorf("%w: comprimento %d é menor que o número de classes habilitadas (%d)", ErrInvalidPolicy, policy.Length, len(sets))
	}

	all := strings.Join(sets, "")
	chars := make([]byte, 0, policy.Length)

	// Garante ao menos um caractere de cada classe habilitada.
	for _, set := range sets {
		c, err := randomChar(set)
		if err != nil {
			Zero(chars)
			return "", err
		}
		chars = append(chars, c)
	}

	// Preenche o restante com o conjunto completo.
	for len(chars) < policy.Length {
		c, err := randomChar(all)
		if err != nil {
			Zero(chars)
			return "", err
		}
		chars = append(chars, c)
	}

	// Fisher-Yates com índice de crypto/rand para não vazar a ordem das classes.
	for i := len(chars) - 1; i > 0; i-- {
		j, err := randomIndex(i + 1)
		if err != nil {
			Zero(chars)
			return "", err
		}
		chars[i], chars[j] = chars[j], chars[i]
	}

	password := string(chars)
	Zero(chars)
	return password, nil
}

// randomChar sorteia um byte de set de forma uniforme.
func randomChar(set string) (byte, error) {
	i, err := randomIndex(len(set))
	if err != nil {
		return 0, err
	}
	return set[i], nil
}

// randomIndex sorteia um inteiro uniforme em [0, n) usando crypto/rand.
func randomIndex(n int) (int, error) {
	if n <= 0 {
		return 0, fmt.Errorf("%w: limite de sorteio inválido (%d)", ErrInvalidPolicy, n)
	}
	v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		return 0, fmt.Errorf("sortear número aleatório: %w", err)
	}
	return int(v.Int64()), nil
}
