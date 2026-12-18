package ui

import (
	"fmt"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/igormatosaa/password-manager/internal/vault"
)

// hiddenPasswordMask é o que aparece no lugar da senha enquanto oculta.
const hiddenPasswordMask = "••••••••"

// deriveEntryPassword calcula a senha da entrada sob demanda a partir da chave
// mestra mantida em memória pelo Store. O retorno deve ser zerado pelo chamador
// (displayPassword/startCopy/copyEntryPassword fazem isso).
func (m Model) deriveEntryPassword(e vault.Entry) ([]byte, error) {
	if m.store == nil {
		return nil, errStoreUnavailable
	}
	return m.store.DerivePassword(e)
}

// displayPassword devolve o texto exibido para a senha: máscara por padrão ou a
// senha derivada em tempo real quando revelada. Nada é armazenado no Model.
func (m Model) displayPassword(e vault.Entry, reveal bool) string {
	if !reveal {
		return hiddenPasswordMask
	}
	pw, err := m.deriveEntryPassword(e)
	if err != nil {
		return "(senha indisponível)"
	}
	text := string(pw)
	zeroBytes(pw)
	return text
}

// copyEntryPassword deriva a senha atual da entrada e inicia a cópia segura
// para o clipboard (com limpeza automática).
func (m Model) copyEntryPassword(e vault.Entry) (tea.Model, tea.Cmd) {
	pw, err := m.deriveEntryPassword(e)
	if err != nil {
		m.setStatus("não foi possível derivar a senha: "+friendlyError(err), statusError)
		return m, nil
	}
	return m, m.startCopy(pw)
}

// startRotation incrementa a versão da entrada e salva os novos parâmetros;
// a senha é recalculada automaticamente porque é derivada da versão.
func (m Model) startRotation(e vault.Entry) (tea.Model, tea.Cmd) {
	if e.Version < 1 {
		e.Version = vault.DefaultPasswordVersion
	}
	if e.Version >= vault.MaxPasswordVersion {
		m.setStatus("versão máxima de rotação atingida", statusError)
		return m, nil
	}
	e.Version++
	e.UpdatedAt = time.Now().UTC()
	if err := e.Validate(); err != nil {
		m.setStatus(friendlyError(err), statusError)
		return m, nil
	}
	m.busy = true
	m.busyLabel = "rotacionando senha..."
	return m, rotateEntryCmd(m.store, e)
}

// generationSummary descreve os parâmetros de geração para exibição.
func generationSummary(e vault.Entry) string {
	var classes []string
	if e.UseUpper {
		classes = append(classes, "maiúsculas")
	}
	if e.UseLower {
		classes = append(classes, "minúsculas")
	}
	if e.UseDigits {
		classes = append(classes, "dígitos")
	}
	if e.UseSymbols {
		classes = append(classes, "símbolos")
	}
	list := "nenhuma"
	if len(classes) > 0 {
		list = strings.Join(classes, ", ")
	}
	return fmt.Sprintf("versão %d • comprimento %d • classes: %s", e.Version, e.Length, list)
}
