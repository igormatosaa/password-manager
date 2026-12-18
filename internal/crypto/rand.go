package crypto

import "crypto/rand"

// fillRandom preenche b com bytes de crypto/rand.
//
// Isolado em um único ponto para deixar explícito que nenhum outro gerador de
// números aleatórios (math/rand em especial) é aceitável neste projeto.
func fillRandom(b []byte) error {
	_, err := rand.Read(b)
	return err
}
