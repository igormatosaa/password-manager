package ui

import (
	"fmt"
	"strings"

	tea "charm.land/bubbletea/v2"

	"github.com/igormatosaa/password-manager/internal/vault"
)

// hiddenPasswordMask é o que aparece no lugar da senha enquanto oculta.
const hiddenPasswordMask = "••••••••"

// displayPassword devolve o texto exibido para a senha: máscara por padrão ou
// a senha aleatória persistida na entrada quando revelada.
func (m Model) displayPassword(e vault.Entry, reveal bool) string {
	if !reveal {
		return hiddenPasswordMask
	}
	if e.Password == "" {
		return "(senha indisponível)"
	}
	return e.Password
}

// copyEntryPassword inicia a cópia segura da senha da entrada para o clipboard
// (com limpeza automática).
func (m Model) copyEntryPassword(e vault.Entry) (tea.Model, tea.Cmd) {
	if e.Password == "" {
		m.setStatus("senha indisponível", statusError)
		return m, nil
	}
	return m, m.startCopy([]byte(e.Password))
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
