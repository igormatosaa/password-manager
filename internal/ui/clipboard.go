package ui

import (
	"crypto/subtle"
	"fmt"
	"sync"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/atotto/clipboard"
)

// defaultClipboardClearAfter é o tempo após o qual a senha copiada é removida
// da área de transferência (se o conteúdo ainda for o mesmo).
const defaultClipboardClearAfter = 20 * time.Second

// clipboardWrite/clipboardRead são variáveis para permitir testes sem tocar na
// área de transferência real do sistema.
var (
	clipboardWrite = clipboard.WriteAll
	clipboardRead  = clipboard.ReadAll
	// clipboardMu serializa leitura/escrita/limpeza para que uma limpeza
	// atrasada nunca apague uma cópia mais nova por corrida entre goroutines.
	clipboardMu sync.Mutex
)

type clipboardCopiedMsg struct {
	seq uint64
	err error
}

type clipboardClearTickMsg struct {
	seq uint64
}

type clipboardClearedMsg struct {
	seq     uint64
	cleared bool
	err     error
}

// zeroBytes sobrescreve o slice com zeros (limpeza defensiva de segredos).
func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// startCopy inicia a cópia segura da senha da entrada: guarda uma cópia local
// apenas para comparar no momento da limpeza, dispara a escrita assíncrona no
// clipboard e zera o slice secret recebido (o chamador transfere a posse).
// Cópias anteriores são oxidadas e sua limpeza pendente torna-se obsoleta
// (comparação por seq).
func (m *Model) startCopy(secret []byte) tea.Cmd {
	zeroBytes(m.clipExpected)
	m.clipExpected = append([]byte(nil), secret...)
	m.clipSeq++
	seq := m.clipSeq
	toWrite := append([]byte(nil), secret...)
	zeroBytes(secret)
	m.setStatus("copiando senha para a área de transferência...", statusInfo)
	return copyClipboardCmd(seq, toWrite)
}

func copyClipboardCmd(seq uint64, secret []byte) tea.Cmd {
	return func() tea.Msg {
		defer zeroBytes(secret)
		clipboardMu.Lock()
		err := clipboardWrite(string(secret))
		clipboardMu.Unlock()
		return clipboardCopiedMsg{seq: seq, err: err}
	}
}

func (m Model) handleClipboardCopied(msg clipboardCopiedMsg) (tea.Model, tea.Cmd) {
	if msg.seq != m.clipSeq {
		return m, nil
	}
	if msg.err != nil {
		zeroBytes(m.clipExpected)
		m.clipExpected = nil
		m.setStatus("falha ao copiar para a área de transferência", statusError)
		return m, nil
	}

	delay := m.clipClearDelay
	if delay <= 0 {
		delay = defaultClipboardClearAfter
	}
	m.setStatus(fmt.Sprintf("senha copiada — limpeza automática em %s", formatDelay(delay)), statusSuccess)
	seq := msg.seq
	return m, tea.Tick(delay, func(time.Time) tea.Msg {
		return clipboardClearTickMsg{seq: seq}
	})
}

func (m Model) handleClipboardTick(msg clipboardClearTickMsg) (tea.Model, tea.Cmd) {
	if msg.seq != m.clipSeq || len(m.clipExpected) == 0 {
		return m, nil
	}
	expected := m.clipExpected
	m.clipExpected = nil
	seq := msg.seq
	return m, func() tea.Msg {
		defer zeroBytes(expected)
		cleared, err := clearClipboardIfSame(expected)
		return clipboardClearedMsg{seq: seq, cleared: cleared, err: err}
	}
}

func (m Model) handleClipboardCleared(msg clipboardClearedMsg) (tea.Model, tea.Cmd) {
	if msg.seq != m.clipSeq {
		return m, nil
	}
	switch {
	case msg.err != nil:
		m.setStatus("falha ao limpar a área de transferência", statusError)
	case msg.cleared:
		m.setStatus("área de transferência limpa", statusSuccess)
	default:
		m.setStatus("área de transferência alterada — conteúdo não foi apagado", statusInfo)
	}
	return m, nil
}

// clearClipboardIfSame lê o clipboard e só o apaga se o conteúdo ainda for
// exatamente o segredo copiado. Se o usuário copiou outra coisa nesse meio
// tempo, o novo conteúdo é preservado.
func clearClipboardIfSame(expected []byte) (bool, error) {
	clipboardMu.Lock()
	defer clipboardMu.Unlock()

	current, err := clipboardRead()
	if err != nil {
		return false, err
	}
	if subtle.ConstantTimeCompare([]byte(current), expected) != 1 {
		return false, nil
	}
	if err := clipboardWrite(""); err != nil {
		return false, err
	}
	return true, nil
}

func formatDelay(d time.Duration) string {
	if d%time.Second == 0 {
		return fmt.Sprintf("%ds", int(d/time.Second))
	}
	return d.String()
}
