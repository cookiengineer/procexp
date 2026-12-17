package app

import (
	"errors"
	"sync"

	"github.com/cookiengineer/procexp/bindings/gtk4"
)

var errPromptCancelled = errors.New("cancelled by user")

// gtkPrompter shows modal GTK dialogs on behalf of the SSH connection
// goroutine. Every widget operation runs on the GTK main thread.
type gtkPrompter struct {
	parent *gtk4.Window
}

func onGTKThread(fn func()) {
	done := make(chan struct{})
	gtk4.IdleAdd(func() {
		defer close(done)
		fn()
	})
	<-done
}

func (p *gtkPrompter) Password(host, user string) (string, error) {
	message := "SSH password authentication\n\n" + user + "@" + host
	return p.promptSecret("SSH password", message)
}

func (p *gtkPrompter) Passphrase(keyPath string) (string, error) {
	message := "Enter the passphrase for the SSH private key:\n" + keyPath
	return p.promptSecret("SSH key passphrase", message)
}

func (p *gtkPrompter) ConfirmHostKey(host, algorithm, fingerprint string) (bool, error) {
	resultCh := make(chan bool, 1)
	onGTKThread(func() {
		dialog := gtk4.WindowNew()
		dialog.SetTitle("Unknown SSH host key")
		dialog.SetModal(true)
		dialog.SetTransientFor(p.parent)
		dialog.SetDefaultSize(520, 240)
		box := gtk4.BoxNew(gtk4.OrientationVertical, 12)
		box.SetMarginStart(18)
		box.SetMarginEnd(18)
		box.SetMarginTop(18)
		box.SetMarginBottom(18)
		message := gtk4.LabelNew(
			"The authenticity of host '" + host + "' cannot be established.\n\n" +
				"Key type: " + algorithm + "\n" +
				"Fingerprint: " + fingerprint + "\n\n" +
				"If you accept it, the key will be added to known_hosts.")
		message.SetWrap(true)
		message.SetXAlign(0)
		box.Append(&message.Widget)
		buttons := gtk4.BoxNew(gtk4.OrientationHorizontal, 8)
		buttons.SetHomogeneous(true)
		var sendOnce sync.Once
		send := func(accepted bool) {
			sendOnce.Do(func() { resultCh <- accepted })
		}
		reject := gtk4.ButtonNewWithLabel("Reject")
		reject.OnClicked(func() {
			send(false)
			dialog.Close()
		})
		buttons.Append(&reject.Widget)
		accept := gtk4.ButtonNewWithLabel("Accept key")
		accept.OnClicked(func() {
			send(true)
			dialog.Close()
		})
		buttons.Append(&accept.Widget)
		box.Append(&buttons.Widget)
		dialog.SetChild(&box.Widget)
		dialog.OnCloseRequest(func() bool {
			send(false)
			return false
		})
		dialog.Present()
	})
	accepted := <-resultCh
	if !accepted {
		return false, nil
	}
	return true, nil
}

func (p *gtkPrompter) promptSecret(title, message string) (string, error) {
	type result struct {
		value string
		err   error
	}
	resultCh := make(chan result, 1)
	onGTKThread(func() {
		dialog := gtk4.WindowNew()
		dialog.SetTitle(title)
		dialog.SetModal(true)
		dialog.SetTransientFor(p.parent)
		dialog.SetDefaultSize(460, 190)
		box := gtk4.BoxNew(gtk4.OrientationVertical, 12)
		box.SetMarginStart(18)
		box.SetMarginEnd(18)
		box.SetMarginTop(18)
		box.SetMarginBottom(18)
		label := gtk4.LabelNew(message)
		label.SetWrap(true)
		label.SetXAlign(0)
		box.Append(&label.Widget)
		entry := gtk4.EntryNew()
		entry.SetVisibility(false)
		entry.SetPlaceholder("Enter secret")
		box.Append(&entry.Widget)
		buttons := gtk4.BoxNew(gtk4.OrientationHorizontal, 8)
		buttons.SetHomogeneous(true)
		var sendOnce sync.Once
		send := func(value string, err error) {
			sendOnce.Do(func() { resultCh <- result{value: value, err: err} })
		}
		cancel := gtk4.ButtonNewWithLabel("Cancel")
		cancel.OnClicked(func() {
			send("", errPromptCancelled)
			dialog.Close()
		})
		buttons.Append(&cancel.Widget)
		confirm := gtk4.ButtonNewWithLabel("Continue")
		confirm.OnClicked(func() {
			send(entry.GetText(), nil)
			dialog.Close()
		})
		buttons.Append(&confirm.Widget)
		box.Append(&buttons.Widget)
		dialog.SetChild(&box.Widget)
		dialog.OnCloseRequest(func() bool {
			send("", errPromptCancelled)
			return false
		})
		dialog.Present()
	})
	answer := <-resultCh
	return answer.value, answer.err
}
