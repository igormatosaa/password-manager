// Package ui implementa a interface de terminal (TUI) do pwm.
//
// A arquitetura segue o modelo Elm do Bubble Tea: Model guarda o estado,
// Update devolve o novo estado e um Cmd, e View apenas renderiza.
package ui

import (
	"strings"

	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"
)

// maxPasswordLen limita o tamanho aceito no campo de master password.
const maxPasswordLen = 256

// Model é o modelo raiz da TUI. Nesta etapa ele contém apenas a tela de
// desbloqueio; as telas de lista e edição entram nas próximas etapas.
type Model struct {
	vaultPath string
	unlock    textinput.Model
	// focusCmd inicia o cursor piscante do campo de desbloqueio.
	focusCmd tea.Cmd
	quitting bool
}

// New cria o modelo raiz apontando para o cofre em vaultPath.
func New(vaultPath string) Model {
	ti := textinput.New()
	ti.Placeholder = "master password"
	ti.EchoMode = textinput.EchoPassword
	ti.EchoCharacter = '•'
	ti.CharLimit = maxPasswordLen

	return Model{
		vaultPath: vaultPath,
		unlock:    ti,
		focusCmd:  ti.Focus(),
	}
}

// Init implementa tea.Model.
func (m Model) Init() tea.Cmd {
	return m.focusCmd
}

// Update implementa tea.Model.
func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.KeyPressMsg:
		switch msg.String() {
		case "ctrl+c", "esc":
			m.quitting = true
			m.unlock.SetValue("")
			return m, tea.Quit
		case "enter":
			// TODO(Etapa 4): derivar a chave, abrir o cofre e trocar de tela.
			// O valor é limpo imediatamente para não ficar retido no modelo.
			m.unlock.SetValue("")
			m.unlock.Blur()
			return m, nil
		}
	}

	var cmd tea.Cmd
	m.unlock, cmd = m.unlock.Update(msg)
	return m, cmd
}

// View implementa tea.Model.
func (m Model) View() tea.View {
	if m.quitting {
		return tea.NewView("")
	}

	var b strings.Builder
	b.WriteString(titleStyle.Render("pwm — cofre local") + "\n\n")
	b.WriteString(labelStyle.Render("Cofre: ") + m.vaultPath + "\n\n")
	b.WriteString(labelStyle.Render("Master password") + "\n")
	b.WriteString(m.unlock.View() + "\n\n")
	b.WriteString(helpStyle.Render("enter abrir • esc / ctrl+c sair"))

	v := tea.NewView(boxStyle.Render(b.String()))
	v.AltScreen = true
	return v
}
