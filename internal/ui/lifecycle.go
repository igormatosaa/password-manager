package ui

import (
	"sync"

	"github.com/igormatosaa/password-manager/internal/storage"
)

// storeHandle compartilha o Store ativo entre as cópias do Model feitas pelo
// Bubble Tea e o chamador de New. Assim o main consegue fechar o banco e zerar
// a chave mestra mesmo quando o Program.Run retorna por erro ou sinal, sem
// depender de qual cópia do Model está em uso.
type storeHandle struct {
	mu    sync.Mutex
	store *storage.Store
}

func (h *storeHandle) set(st *storage.Store) {
	if h == nil {
		return
	}
	h.mu.Lock()
	old := h.store
	h.store = st
	h.mu.Unlock()
	if old != nil && old != st {
		_ = old.Close()
	}
}

func (h *storeHandle) close() error {
	if h == nil {
		return nil
	}
	h.mu.Lock()
	st := h.store
	h.store = nil
	h.mu.Unlock()
	if st != nil {
		return st.Close()
	}
	return nil
}

// Close zera a chave mestra em memória e fecha a conexão SQLite do cofre
// aberto, se houver. É seguro chamar mais de uma vez e após o encerramento
// normal da TUI (quando não resta nada aberto).
func (m Model) Close() error {
	return m.holder.close()
}
