package ui

import (
	"strings"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
)

// setLoginFocus alterna o foco entre master password e confirmação.
func (m *Model) setLoginFocus(idx int) tea.Cmd {
	m.login.password.Blur()
	m.login.confirm.Blur()
	m.login.focus = idx
	if idx == 1 {
		return m.login.confirm.Focus()
	}
	return m.login.password.Focus()
}

func (m Model) updateLogin(msg tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "ctrl+t":
		m.login.reveal = !m.login.reveal
		applyEcho(&m.login.password, m.login.reveal)
		applyEcho(&m.login.confirm, m.login.reveal)
		return m, nil

	case "esc":
		return m.quit()

	case "tab", "shift+tab":
		if !m.creating {
			return m, nil
		}
		next := 0
		if m.login.focus == 0 {
			next = 1
		}
		cmd := m.setLoginFocus(next)
		return m, cmd

	case "enter":
		// No modo de criação, o primeiro enter avança para a confirmação.
		if m.creating && m.login.focus == 0 {
			if m.login.password.Value() == "" {
				m.login.err = "a master password não pode ser vazia"
				return m, nil
			}
			m.login.err = ""
			cmd := m.setLoginFocus(1)
			return m, cmd
		}
		return m.submitLogin()
	}

	var cmd tea.Cmd
	if m.creating && m.login.focus == 1 {
		m.login.confirm, cmd = m.login.confirm.Update(msg)
	} else {
		m.login.password, cmd = m.login.password.Update(msg)
	}
	return m, cmd
}

func (m Model) submitLogin() (tea.Model, tea.Cmd) {
	pw := m.login.password.Value()
	if pw == "" {
		m.login.err = "a master password não pode ser vazia"
		cmd := m.setLoginFocus(0)
		return m, cmd
	}
	if m.creating && m.login.confirm.Value() != pw {
		m.login.err = "as senhas não conferem"
		m.login.confirm.SetValue("")
		cmd := m.setLoginFocus(1)
		return m, cmd
	}

	secret := []byte(pw)
	m.login.err = ""
	m.login.password.SetValue("")
	m.login.confirm.SetValue("")
	m.login.password.Blur()
	m.login.confirm.Blur()

	m.busy = true
	if m.creating {
		m.busyLabel = "criando cofre e derivando chave (Argon2id)..."
	} else {
		m.busyLabel = "desbloqueando cofre e derivando chave (Argon2id)..."
	}

	// authCmd roda em goroutine própria via tea.Cmd e zera secret ao final.
	return m, authCmd(m.path, secret, m.creating)
}

func (m Model) viewLogin() string {
	lines := []string{
		titleStyle.Render("pwm — cofre local"),
		"",
		labelStyle.Render("Cofre: ") + m.path,
		"",
	}

	// Rótulos e campos formam um bloco de largura fixa, centralizado pela
	// moldura, com o rótulo alinhado ao texto do campo.
	width := m.fieldBlockWidth()
	addField := func(body *[]string, label string, active bool, view string) {
		*body = append(*body, padLine(loginFieldLabel(label, active), width, lipgloss.Left))
		*body = append(*body, padLine(view+"  ", width, lipgloss.Left))
	}

	var body []string
	if m.creating {
		lines = append(lines,
			labelStyle.Render("Primeiro uso: crie uma master password para proteger o cofre."),
			"",
		)
		addField(&body, "Master password", m.login.focus == 0, m.login.password.View())
		body = append(body, padLine("", width, lipgloss.Left))
		addField(&body, "Confirmar master password", m.login.focus == 1, m.login.confirm.View())
	} else {
		lines = append(lines,
			labelStyle.Render("Digite a master password para desbloquear o cofre."),
			"",
		)
		addField(&body, "Master password", true, m.login.password.View())
	}
	lines = append(lines, strings.Join(body, "\n"), "")

	if m.login.err != "" {
		lines = append(lines, errorStyle.Render(m.login.err), "")
	}
	if st := m.statusView(); st != "" {
		lines = append(lines, st, "")
	}

	if m.creating {
		lines = append(lines, helpStyle.Render(
			"tab alternar campo • ctrl+t mostrar/ocultar • enter avançar/criar • esc / ctrl+c sair",
		))
	} else {
		lines = append(lines, helpStyle.Render(
			"ctrl+t mostrar/ocultar • enter desbloquear • esc / ctrl+c sair",
		))
	}

	return joinLines(lines)
}

func loginFieldLabel(text string, active bool) string {
	if active {
		return fieldLabelStyle.Render("▸ " + text)
	}
	return labelStyle.Render("  " + text)
}
