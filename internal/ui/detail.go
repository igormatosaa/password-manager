package ui

import (
	"strings"

	tea "charm.land/bubbletea/v2"
)

func (m Model) updateDetail(msg tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "q":
		return m.quit()

	case "esc", "backspace", "enter":
		m.screen = screenList
		m.clearStatus()
		return m, nil

	case "p", " ", "space":
		m.detail.reveal = !m.detail.reveal

	case "c":
		return m.copyEntryPassword(m.detail.entry)

	case "R":
		return m.startRotation(m.detail.entry)

	case "e":
		e := m.detail.entry
		return m.openForm(&e, screenDetail)

	case "d", "delete":
		m.deleting = true
		m.deleteTarget = m.detail.entry
		m.clearStatus()
		return m, nil

	case "up", "k":
		m.moveDetail(-1)
	case "down", "j":
		m.moveDetail(1)
	}
	return m, nil
}

func (m *Model) moveDetail(delta int) {
	vis := m.visibleEntries()
	idx := -1
	for i := range vis {
		if vis[i].ID == m.detail.entry.ID {
			idx = i
			break
		}
	}
	if idx < 0 {
		return
	}
	next := idx + delta
	if next < 0 || next >= len(vis) || next == idx {
		return
	}
	m.list.cursor = next
	m.ensureVisible(len(vis))
	m.detail.entry = vis[next]
}

func (m Model) viewDetail() string {
	e := m.detail.entry
	var b strings.Builder

	b.WriteString(titleStyle.Render("Detalhes da entrada"))
	b.WriteString("\n\n")

	writeField := func(label, value string) {
		b.WriteString(labelStyle.Render(label+": ") + value + "\n")
	}

	writeField("Título", e.Title)
	writeField("Usuário", displayOrDash(e.Username))
	writeField("Senha", m.displayPassword(e, m.detail.reveal))
	writeField("Geração", generationSummary(e))
	writeField("URL", displayOrDash(e.URL))
	if e.Notes == "" {
		writeField("Notas", "—")
	} else {
		writeField("Notas", strings.ReplaceAll(e.Notes, "\n", "\n  "))
	}
	b.WriteString("\n")
	writeField("Criado em", formatTimestamp(e.CreatedAt))
	writeField("Atualizado em", formatTimestamp(e.UpdatedAt))
	b.WriteString("\n")

	if m.deleting {
		b.WriteString(m.confirmDeleteView() + "\n")
		return b.String()
	}

	if st := m.statusView(); st != "" {
		b.WriteString(st + "\n\n")
	}
	if m.detail.reveal {
		b.WriteString(helpStyle.Render("senha visível — p ocultar") + "\n")
	} else {
		b.WriteString(helpStyle.Render("senha oculta — p mostrar") + "\n")
	}
	b.WriteString(helpStyle.Render(
		"j/k navegar • c copiar • R rotacionar • e editar • d excluir",
	) + "\n")
	b.WriteString(helpStyle.Render(
		"esc voltar • q sair",
	))
	return b.String()
}
