// Package crypto concentra a derivação de chave, a criptografia autenticada
// e a geração de senhas do cofre.
//
// Regras obrigatórias do projeto (ver AGENTS.md):
//   - nenhum algoritmo próprio é implementado aqui; usamos apenas a biblioteca
//     padrão (crypto/aes, crypto/cipher, crypto/rand) e golang.org/x/crypto;
//   - toda aleatoriedade vem de crypto/rand, nunca de math/rand;
//   - material sensível (master password, chave derivada, texto plano, senhas
//     geradas) jamais é registrado em log nem incluído em mensagens de erro;
//   - buffers com segredos devem ser zerados com Zero assim que não forem mais
//     necessários.
package crypto

import (
	"errors"
	"fmt"
	"runtime"

	"golang.org/x/crypto/argon2"
)

// Parâmetros padrão do Argon2id usados na derivação da chave mestra.
//
// Cofres novos gravam esses parâmetros em kdf_params (vault_meta), então
// alterá-los aqui não invalida cofres já existentes: a leitura usa os valores
// persistidos no banco.
const (
	argonTime    uint32 = 3
	argonMemory  uint32 = 64 * 1024 // 64 MiB
	argonThreads uint8  = 4
	argonKeyLen  uint32 = KeyLen
)

// KDFParams são os parâmetros do Argon2id persistidos junto ao cofre.
type KDFParams struct {
	Time    uint32 `json:"time"`
	Memory  uint32 `json:"memory_kib"`
	Threads uint8  `json:"threads"`
	KeyLen  uint32 `json:"key_len"`
}

// Limites de sanidade para parâmetros lidos do disco: impedem que metadados
// adulterados forcem consumo abusivo de memória/CPU.
const (
	minKDFTime    = 1
	maxKDFTime    = 10
	minKDFMemory  = 8 * 1024    // 8 MiB
	maxKDFMemory  = 1024 * 1024 // 1 GiB
	minKDFThreads = 1
	maxKDFThreads = 16
)

// DefaultKDFParams devolve os parâmetros padrão do projeto (Argon2id com
// 3 iterações, 64 MiB, 4 threads e chave de 32 bytes).
func DefaultKDFParams() KDFParams {
	return KDFParams{
		Time:    argonTime,
		Memory:  argonMemory,
		Threads: argonThreads,
		KeyLen:  argonKeyLen,
	}
}

// Validate rejeita parâmetros fora dos limites aceitos. A mensagem cita apenas
// números de parâmetros, nunca segredos.
func (p KDFParams) Validate() error {
	switch {
	case p.Time < minKDFTime || p.Time > maxKDFTime:
		return fmt.Errorf("%w: time %d fora do intervalo [%d, %d]", ErrInvalidKDFParams, p.Time, minKDFTime, maxKDFTime)
	case p.Threads < minKDFThreads || p.Threads > maxKDFThreads:
		return fmt.Errorf("%w: threads %d fora do intervalo [%d, %d]", ErrInvalidKDFParams, p.Threads, minKDFThreads, maxKDFThreads)
	case p.Memory < minKDFMemory || p.Memory > maxKDFMemory:
		return fmt.Errorf("%w: memory_kib %d fora do intervalo [%d, %d]", ErrInvalidKDFParams, p.Memory, minKDFMemory, maxKDFMemory)
	case p.Memory < 8*uint32(p.Threads):
		return fmt.Errorf("%w: memory_kib %d insuficiente para %d threads", ErrInvalidKDFParams, p.Memory, p.Threads)
	case p.KeyLen != KeyLen:
		return fmt.Errorf("%w: key_len %d, esperado %d", ErrInvalidKDFParams, p.KeyLen, KeyLen)
	}
	return nil
}

const (
	// SaltLen é o tamanho do salt por cofre, em bytes.
	SaltLen = 16
	// KeyLen é o tamanho da chave mestra em bytes (AES-256).
	KeyLen = 32
	// NonceLen é o tamanho do nonce do AES-GCM (96 bits), em bytes.
	NonceLen = 12
	// TagLen é o tamanho da tag de autenticação do GCM, em bytes.
	TagLen = 16
)

var (
	// ErrEmptySecret indica que uma entrada obrigatória estava vazia.
	ErrEmptySecret = errors.New("segredo vazio")
	// ErrInvalidKey indica chave com tamanho diferente de KeyLen.
	ErrInvalidKey = errors.New("chave inválida")
	// ErrInvalidSalt indica salt com tamanho diferente de SaltLen.
	ErrInvalidSalt = errors.New("salt inválido")
	// ErrMalformedData indica dados que não seguem o formato esperado.
	ErrMalformedData = errors.New("dados cifrados malformados")
	// ErrDecrypt indica falha de autenticação: senha incorreta ou dado
	// adulterado. Mensagens de erro nunca detalham o motivo exato para não
	// servir de oráculo.
	ErrDecrypt = errors.New("falha ao autenticar os dados: senha incorreta ou arquivo adulterado")
	// ErrInvalidPolicy indica uma política de senha impossível de atender.
	ErrInvalidPolicy = errors.New("política de senha inválida")
	// ErrInvalidKDFParams indica parâmetros de Argon2id inválidos.
	ErrInvalidKDFParams = errors.New("parâmetros KDF inválidos")
)

// NewSalt gera um salt aleatório único para um novo cofre.
func NewSalt() ([]byte, error) {
	salt := make([]byte, SaltLen)
	if err := fillRandom(salt); err != nil {
		return nil, fmt.Errorf("gerar salt: %w", err)
	}
	return salt, nil
}

// DeriveKey deriva a chave mestra de KeyLen bytes a partir da master password
// e do salt do cofre, usando Argon2id.
//
// A master password NÃO é modificada nem zerada por esta função: o chamador é
// dono do buffer e deve zerá-lo junto com a chave retornada (Zero) quando não
// forem mais necessários.
func DeriveKey(masterPassword, salt []byte) ([]byte, error) {
	return DeriveKeyWithParams(masterPassword, salt, DefaultKDFParams())
}

// DeriveKeyWithParams é como DeriveKey, mas usa os parâmetros persistidos no
// cofre (kdf_params). Os parâmetros são validados antes do uso.
func DeriveKeyWithParams(masterPassword, salt []byte, p KDFParams) ([]byte, error) {
	if len(masterPassword) == 0 {
		return nil, ErrEmptySecret
	}
	if len(salt) != SaltLen {
		return nil, fmt.Errorf("%w: %d bytes, esperado %d", ErrInvalidSalt, len(salt), SaltLen)
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}

	key := argon2.IDKey(masterPassword, salt, p.Time, p.Memory, p.Threads, p.KeyLen)
	return key, nil
}

// Zero sobrescreve b com zeros. Use em buffers que guardaram master password,
// chave derivada, senha gerada ou texto plano.
func Zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
	// Impede que o compilador descarte a escrita, já que b não é lido depois.
	runtime.KeepAlive(b)
}
