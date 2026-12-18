package ui

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/igormatosaa/password-manager/internal/storage"
)

func TestCallerCloseCleansActiveStore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.db")
	original := New(path)
	m := original // cópias compartilham o mesmo storeHandle

	m.login.password.SetValue(testMasterPassword)
	m, _ = press(t, m, "enter")
	m.login.confirm.SetValue(testMasterPassword)
	m, cmd := press(t, m, "enter")
	raw := execCmd(t, cmd)
	auth, ok := raw.(authDoneMsg)
	if !ok || auth.err != nil {
		t.Fatalf("authCmd: %T err=%v", raw, auth.err)
	}
	m, _ = updateModel(t, m, auth)

	st := m.store
	if st == nil || st.Locked() {
		t.Fatal("store deveria estar aberto e desbloqueado")
	}

	// O main mantém a cópia original de Model; Close nela precisa fechar o
	// store ativo mesmo que as atualizações tenham ocorrido em outra cópia.
	if err := original.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if !st.Locked() {
		t.Fatal("Close pela cópia original não zerou a chave mestra")
	}
	if _, err := st.ListEntries(); !errors.Is(err, storage.ErrLocked) {
		t.Fatalf("ListEntries após Close: err=%v, esperado ErrLocked", err)
	}
	// Idempotente.
	if err := original.Close(); err != nil {
		t.Fatalf("Close repetido: %v", err)
	}
	if err := m.Close(); err != nil {
		t.Fatalf("Close em outra cópia: %v", err)
	}
}
