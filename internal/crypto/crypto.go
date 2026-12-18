// Package crypto concentra a derivação de chave e a criptografia autenticada
// do cofre.
//
// Regras obrigatórias do projeto (ver AGENTS.md):
//   - nenhum algoritmo próprio é implementado aqui; usamos apenas a biblioteca
//     padrão (crypto/aes, crypto/cipher, crypto/rand) e golang.org/x/crypto;
//   - toda aleatoriedade vem de crypto/rand, nunca de math/rand;
//   - material sensível (master password, chave derivada, texto plano) jamais é
//     registrado em log nem incluído em mensagens de erro;
//   - buffers com segredos devem ser zerados com Zero assim que não forem mais
//     necessários.
//
// TODO(Etapa 2): envelope AEAD (AES-256-GCM) com nonce aleatório por gravação e
// geração de senhas com crypto/rand.
package crypto

import (
	"errors"
	"runtime"

	"golang.org/x/crypto/argon2"
)

// Parâmetros do Argon2id usados na derivação da chave mestra.
//
// Alterá-los invalida cofres já gravados, a menos que os valores sejam
// persistidos junto ao arquivo do cofre. Ao mudar qualquer constante abaixo,
// atualize o formato do envelope.
const (
	argonTime    uint32 = 3
	argonMemory  uint32 = 64 * 1024 // 64 MiB
	argonThreads uint8  = 4
	argonKeyLen  uint32 = 32 // 256 bits: tamanho exigido pelo AES-256-GCM
)

// SaltLen é o tamanho recomendado do salt por cofre, em bytes.
const SaltLen = 16

// ErrEmptySecret indica que uma entrada obrigatória estava vazia.
var ErrEmptySecret = errors.New("segredo vazio")

// NewSalt gera um salt aleatório único para um novo cofre.
func NewSalt() ([]byte, error) {
	salt := make([]byte, SaltLen)
	if err := fillRandom(salt); err != nil {
		return nil, err
	}
	return salt, nil
}

// DeriveKey deriva a chave mestra de 32 bytes a partir da master password e do
// salt do cofre, usando Argon2id.
//
// O chamador é responsável por zerar a chave retornada com Zero.
func DeriveKey(masterPassword, salt []byte) ([]byte, error) {
	if len(masterPassword) == 0 {
		return nil, ErrEmptySecret
	}
	if len(salt) == 0 {
		return nil, errors.New("salt vazio")
	}

	key := argon2.IDKey(masterPassword, salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	return key, nil
}

// Zero sobrescreve b com zeros. Use em buffers que guardaram master password,
// chave derivada ou senhas em texto plano.
func Zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
	// Impede que o compilador descarte a escrita, já que b não é lido depois.
	runtime.KeepAlive(b)
}
