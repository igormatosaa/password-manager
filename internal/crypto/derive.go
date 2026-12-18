package crypto

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"strings"

	"golang.org/x/crypto/hkdf"
)

// Limites e padrões da senha derivada por entrada.
const (
	// DefaultPasswordVersion é a versão inicial do contador de rotação.
	DefaultPasswordVersion = 1
	// DefaultPasswordLength é o comprimento padrão da senha derivada.
	DefaultPasswordLength = 16
	// MinPasswordLength e MaxPasswordLength limitam o comprimento da senha
	// derivada. O máximo também mantém a amostragem por byte dentro de [0, 256).
	MinPasswordLength = 1
	MaxPasswordLength = 256
	// MaxPasswordVersion evita estouro de inteiro ao rotacionar o contador.
	MaxPasswordVersion = 1<<31 - 1
)

// deriveDomain separa esta derivação de qualquer outro uso da chave mestra.
const deriveDomain = "pwm:derived-password:v1"

// PasswordParams descreve os parâmetros determinísticos de uma entrada usados
// para derivar sua senha a partir da chave mestra em memória. Nenhum desses
// valores é secreto; a senha final nunca é persistida.
type PasswordParams struct {
	Title    string
	Username string
	Version  int
	Length   int
	Upper    bool
	Lower    bool
	Digits   bool
	Symbols  bool
}

// DefaultPasswordParams devolve os padrões: versão 1, comprimento 16 e todas
// as classes de caracteres habilitadas.
func DefaultPasswordParams() PasswordParams {
	return PasswordParams{
		Version: DefaultPasswordVersion,
		Length:  DefaultPasswordLength,
		Upper:   true,
		Lower:   true,
		Digits:  true,
		Symbols: true,
	}
}

// classes devolve os conjuntos habilitados em ordem fixa.
func (p PasswordParams) classes() []string {
	var sets []string
	if p.Upper {
		sets = append(sets, upperChars)
	}
	if p.Lower {
		sets = append(sets, lowerChars)
	}
	if p.Digits {
		sets = append(sets, digitChars)
	}
	if p.Symbols {
		sets = append(sets, symbolChars)
	}
	return sets
}

// DerivePassword deriva deterministicamente a senha de uma entrada usando
// HKDF-SHA256 sobre a chave mestra (já derivada por Argon2id), com info
// canônica contendo título, usuário, versão, comprimento e classes.
//
// A mesma chave mestra e os mesmos parâmetros sempre produzem a mesma senha;
// alterar qualquer parâmetro (inclusive a versão) produz outra senha. O retorno
// é um []byte para que o chamador possa zerá-lo com Zero após o uso.
func DerivePassword(masterKey []byte, params PasswordParams) ([]byte, error) {
	if len(masterKey) != KeyLen {
		return nil, fmt.Errorf("%w: %d bytes, esperado %d", ErrInvalidKey, len(masterKey), KeyLen)
	}

	sets := params.classes()
	if len(sets) == 0 {
		return nil, fmt.Errorf("%w: nenhuma classe de caracteres habilitada", ErrInvalidPolicy)
	}
	if params.Version < 1 || params.Version > MaxPasswordVersion {
		return nil, fmt.Errorf("%w: versão %d fora do intervalo [1, %d]", ErrInvalidPolicy, params.Version, MaxPasswordVersion)
	}
	if params.Length < MinPasswordLength || params.Length > MaxPasswordLength {
		return nil, fmt.Errorf("%w: comprimento %d fora do intervalo [%d, %d]", ErrInvalidPolicy, params.Length, MinPasswordLength, MaxPasswordLength)
	}
	if params.Length < len(sets) {
		return nil, fmt.Errorf("%w: comprimento %d é menor que o número de classes habilitadas (%d)", ErrInvalidPolicy, params.Length, len(sets))
	}

	info := encodePasswordInfo(params)
	reader := hkdf.New(sha256.New, masterKey, []byte(deriveDomain), info)
	stream := &passwordStream{r: reader}

	all := strings.Join(sets, "")
	chars := make([]byte, 0, params.Length)
	fail := func(err error) ([]byte, error) {
		Zero(chars)
		return nil, err
	}

	// Garante ao menos um caractere de cada classe habilitada.
	for _, set := range sets {
		i, err := stream.index(len(set))
		if err != nil {
			return fail(err)
		}
		chars = append(chars, set[i])
	}
	// Preenche o restante com a união das classes habilitadas.
	for len(chars) < params.Length {
		i, err := stream.index(len(all))
		if err != nil {
			return fail(err)
		}
		chars = append(chars, all[i])
	}
	// Embaralhamento Fisher-Yates determinístico com o mesmo fluxo HKDF.
	for i := len(chars) - 1; i > 0; i-- {
		j, err := stream.index(i + 1)
		if err != nil {
			return fail(err)
		}
		chars[i], chars[j] = chars[j], chars[i]
	}
	return chars, nil
}

// encodePasswordInfo serializa os parâmetros de forma canônica e sem
// ambiguidade: strings têm o comprimento prefixado em 4 bytes big-endian e os
// inteiros são big-endian fixos.
func encodePasswordInfo(p PasswordParams) []byte {
	info := make([]byte, 0, 8+len(p.Title)+len(p.Username)+8+4+1)
	info = appendLengthPrefixed(info, p.Title)
	info = appendLengthPrefixed(info, p.Username)
	info = binary.BigEndian.AppendUint64(info, uint64(p.Version))
	info = binary.BigEndian.AppendUint32(info, uint32(p.Length))
	var flags byte
	if p.Upper {
		flags |= 1 << 0
	}
	if p.Lower {
		flags |= 1 << 1
	}
	if p.Digits {
		flags |= 1 << 2
	}
	if p.Symbols {
		flags |= 1 << 3
	}
	return append(info, flags)
}

func appendLengthPrefixed(dst []byte, s string) []byte {
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(s)))
	return append(dst, s...)
}

// passwordStream consome bytes do fluxo HKDF com seleção uniforme sem viés de
// módulo (rejection sampling).
type passwordStream struct {
	r   io.Reader
	one [1]byte
}

func (s *passwordStream) readByte() (byte, error) {
	if _, err := io.ReadFull(s.r, s.one[:]); err != nil {
		return 0, fmt.Errorf("derivar senha: fluxo HKDF: %w", err)
	}
	return s.one[0], nil
}

// index sorteia uniformemente um inteiro em [0, n) a partir do fluxo. Como
// n <= 256, um byte basta após descartar os valores acima do maior múltiplo de n.
func (s *passwordStream) index(n int) (int, error) {
	if n <= 0 || n > 256 {
		return 0, fmt.Errorf("%w: faixa de seleção inválida (%d)", ErrInvalidPolicy, n)
	}
	limit := 256 - (256 % n)
	for {
		b, err := s.readByte()
		if err != nil {
			return 0, err
		}
		if int(b) < limit {
			return int(b) % n, nil
		}
	}
}
