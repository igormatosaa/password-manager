package ui

import (
	"charm.land/bubbles/v2/textinput"
)

// maxPasswordLen limita o tamanho aceito nos campos de master password.
const maxPasswordLen = 256

func newInput(placeholder string, charLimit int, password bool) textinput.Model {
	ti := textinput.New()
	ti.Placeholder = placeholder
	ti.Prompt = "> "
	ti.CharLimit = charLimit
	if password {
		ti.EchoMode = textinput.EchoPassword
		ti.EchoCharacter = '•'
	}
	return ti
}

// applyEcho alterna o campo entre texto visível e máscara de senha, mantendo
// o valor atual.
func applyEcho(ti *textinput.Model, reveal bool) {
	if reveal {
		ti.EchoMode = textinput.EchoNormal
	} else {
		ti.EchoMode = textinput.EchoPassword
		ti.EchoCharacter = '•'
	}
}
