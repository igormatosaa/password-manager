package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"fmt"
)

// Formato do envelope gravado em disco:
//
//	magic   [4]byte  "PWMv"
//	version [1]byte  1
//	salt    [16]byte salt do cofre (usado pelo Argon2id)
//	nonce   [12]byte nonce único da gravação
//	payload [n]byte  ciphertext + tag de 16 bytes do AES-256-GCM
//
// O cabeçalho (magic, version, salt) é autenticado como AAD do GCM: qualquer
// alteração em qualquer byte do envelope — inclusive no salt — faz a
// autenticação falhar.
const (
	envelopeMagic   = "PWMv"
	envelopeVersion = byte(1)

	headerSaltOffset  = len(envelopeMagic) + 1
	EnvelopeHeaderLen = headerSaltOffset + SaltLen
)

// newGCM cria o AES-256-GCM a partir da chave mestra.
func newGCM(key []byte) (cipher.AEAD, error) {
	if len(key) != KeyLen {
		return nil, fmt.Errorf("%w: %d bytes, esperado %d", ErrInvalidKey, len(key), KeyLen)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// Encrypt cifra plaintext com AES-256-GCM usando key.
//
// Um nonce novo é sorteado com crypto/rand a cada chamada — nunca é
// reutilizado. O resultado é nonce || ciphertext || tag, ou seja, um nonce
// aleatório por gravação.
func Encrypt(key, plaintext []byte) ([]byte, error) {
	return encryptWithAAD(key, plaintext, nil)
}

// Decrypt reverte Encrypt. Devolve ErrDecrypt se a chave estiver errada ou se
// qualquer byte dos dados tiver sido adulterado.
func Decrypt(key, sealed []byte) ([]byte, error) {
	return decryptWithAAD(key, sealed, nil)
}

// EncryptWithAAD é como Encrypt, mas autentica também aad (dados associados,
// que não são cifrados). Alterar aad depois faz DecryptWithAAD falhar; é útil
// para amarrar o ciphertext a metadados da linha (ex.: id e título).
func EncryptWithAAD(key, plaintext, aad []byte) ([]byte, error) {
	return encryptWithAAD(key, plaintext, aad)
}

// DecryptWithAAD reverte EncryptWithAAD. Devolve ErrDecrypt se a chave, o
// ciphertext ou o aad estiverem errados/adulterados.
func DecryptWithAAD(key, sealed, aad []byte) ([]byte, error) {
	return decryptWithAAD(key, sealed, aad)
}

// encryptWithAAD cifra e autentica aad junto com o texto cifrado. O layout do
// retorno é nonce || ciphertext || tag.
func encryptWithAAD(key, plaintext, aad []byte) ([]byte, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}

	nonce := make([]byte, gcm.NonceSize())
	if err := fillRandom(nonce); err != nil {
		return nil, fmt.Errorf("gerar nonce: %w", err)
	}

	// Seal devolve ciphertext || tag.
	sealed := gcm.Seal(nil, nonce, plaintext, aad)

	out := make([]byte, 0, len(nonce)+len(sealed))
	out = append(out, nonce...)
	out = append(out, sealed...)
	return out, nil
}

// decryptWithAAD abre o resultado de encryptWithAAD.
func decryptWithAAD(key, sealed, aad []byte) ([]byte, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}

	nonceSize := gcm.NonceSize()
	if len(sealed) < nonceSize+gcm.Overhead() {
		return nil, ErrMalformedData
	}

	nonce, ciphertext := sealed[:nonceSize], sealed[nonceSize:]
	plaintext, err := gcm.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		// O erro do GCM não é exposto: qualquer falha de autenticação vira
		// ErrDecrypt, sem detalhes que ajudem a distinguir causas.
		return nil, ErrDecrypt
	}
	return plaintext, nil
}

// Seal cifra plaintext com key e devolve um envelope completo, pronto para ser
// gravado pelo pacote storage:
//
//	"PWMv" | versão | salt | nonce | ciphertext+tag
//
// O salt é incluído no envelope (não é segredo) e autenticado como AAD. Um
// nonce novo é sorteado a cada chamada, portanto duas gravações do mesmo
// conteúdo produzem envelopes diferentes.
func Seal(key, salt, plaintext []byte) ([]byte, error) {
	if len(salt) != SaltLen {
		return nil, fmt.Errorf("%w: %d bytes, esperado %d", ErrInvalidSalt, len(salt), SaltLen)
	}

	header := make([]byte, 0, EnvelopeHeaderLen)
	header = append(header, envelopeMagic...)
	header = append(header, envelopeVersion)
	header = append(header, salt...)

	sealed, err := encryptWithAAD(key, plaintext, header)
	if err != nil {
		return nil, err
	}

	envelope := make([]byte, 0, len(header)+len(sealed))
	envelope = append(envelope, header...)
	envelope = append(envelope, sealed...)
	return envelope, nil
}

// Open valida o envelope e devolve o texto plano de Seal.
//
// Devolve ErrMalformedData para envelope truncado ou com magic/versão
// desconhecidos, e ErrDecrypt quando a autenticação falha (chave errada ou
// qualquer byte adulterado).
func Open(key, envelope []byte) ([]byte, error) {
	header, sealed, err := splitEnvelope(envelope)
	if err != nil {
		return nil, err
	}
	return decryptWithAAD(key, sealed, header)
}

// SaltOf extrai o salt do envelope para que a chave possa ser derivada antes
// de Open. O salt devolvido é uma cópia.
func SaltOf(envelope []byte) ([]byte, error) {
	header, _, err := splitEnvelope(envelope)
	if err != nil {
		return nil, err
	}
	salt := make([]byte, SaltLen)
	copy(salt, header[headerSaltOffset:EnvelopeHeaderLen])
	return salt, nil
}

// splitEnvelope valida o cabeçalho e separa header (AAD) de sealed
// (nonce || ciphertext || tag). Os slices retornados apontam para envelope.
func splitEnvelope(envelope []byte) (header, sealed []byte, err error) {
	minLen := EnvelopeHeaderLen + NonceLen + TagLen
	if len(envelope) < minLen {
		return nil, nil, ErrMalformedData
	}
	if string(envelope[:len(envelopeMagic)]) != envelopeMagic {
		return nil, nil, ErrMalformedData
	}
	if envelope[len(envelopeMagic)] != envelopeVersion {
		return nil, nil, fmt.Errorf("%w: versão %d não suportada", ErrMalformedData, envelope[len(envelopeMagic)])
	}

	header = envelope[:EnvelopeHeaderLen]
	sealed = envelope[EnvelopeHeaderLen:]
	if len(sealed) < NonceLen+TagLen {
		return nil, nil, ErrMalformedData
	}
	return header, sealed, nil
}
