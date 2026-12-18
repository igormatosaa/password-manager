// Package storage persiste o cofre cifrado em disco.
//
// Contrato de escrita (ver AGENTS.md):
//  1. serializar o envelope JÁ CIFRADO (este pacote nunca vê texto plano);
//  2. criar um arquivo temporário no MESMO diretório do cofre;
//  3. gravar, Chmod(0600), Sync() e Close();
//  4. os.Rename para o caminho final, que é atômico dentro do mesmo sistema de
//     arquivos e evita corromper o cofre em caso de falha no meio da escrita.
//
// TODO(Etapa 3): implementar Save seguindo os quatro passos acima e tratar
// permissões/backup do cofre existente.
package storage

import (
	"errors"
	"os"
)

// ErrVaultNotFound indica que ainda não existe cofre no caminho configurado.
var ErrVaultNotFound = errors.New("cofre não encontrado")

// ErrNotImplemented indica operação ainda não implementada nesta etapa.
var ErrNotImplemented = errors.New("operação de storage ainda não implementada")

// Store lê e grava o envelope cifrado em um caminho fixo.
type Store struct {
	path string
}

// NewStore cria um Store para o arquivo de cofre em path.
func NewStore(path string) *Store {
	return &Store{path: path}
}

// Path devolve o caminho do arquivo de cofre.
func (s *Store) Path() string {
	return s.path
}

// Load devolve o envelope cifrado gravado em disco.
//
// O resultado é opaco: descriptografar é responsabilidade de internal/crypto.
func (s *Store) Load() ([]byte, error) {
	data, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrVaultNotFound
	}
	if err != nil {
		return nil, err
	}
	return data, nil
}

// Save grava o envelope cifrado de forma atômica.
func (s *Store) Save(envelope []byte) error {
	if len(envelope) == 0 {
		return errors.New("envelope vazio")
	}
	return ErrNotImplemented
}
