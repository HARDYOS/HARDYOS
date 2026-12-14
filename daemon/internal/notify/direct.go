package notify

import (
	"context"
	"errors"
	"time"
)

// ErrNoEmailChannel: no turned-on e-mail channel (SMTP or Amazon SES) to
// send with.
var ErrNoEmailChannel = errors.New("no e-mail channel is set up (Control Panel › Notifications)")

// emailChannel is the first turned-on e-mail channel.
func (d *Dispatcher) emailChannel(ctx context.Context) (*channelRow, error) {
	list, err := d.Channels.List(ctx)
	if err != nil {
		return nil, err
	}
	for _, c := range list {
		if !c.Enabled || (c.Type != TypeSMTP && c.Type != TypeSES) {
			continue
		}
		ch, err := d.Channels.get(ctx, c.ID, true)
		if err != nil {
			continue
		}
		return ch, nil
	}
	return nil, ErrNoEmailChannel
}

// EmailAvailable reports whether SendDirect has a channel to send with.
func (d *Dispatcher) EmailAvailable(ctx context.Context) bool {
	_, err := d.emailChannel(ctx)
	return err == nil
}

// SendDirect sends one short message to one address with the first
// turned-on e-mail channel, instead of the channel's own recipients. It is
// for a person HardlineOS answers (an account request's decision, decision
// 592), never for alerts: callers must only pass an address the
// administrator has seen and acted on. The address is checked like a
// channel's recipient; headers are built so the text can't add any.
func (d *Dispatcher) SendDirect(ctx context.Context, to, subject, body string) error {
	if err := checkAddress("recipient", to); err != nil {
		return err
	}
	ch, err := d.emailChannel(ctx)
	if err != nil {
		return err
	}
	c := *ch
	c.Config.To = []string{to}
	s := d.Settings(ctx)
	m := d.message(Event{Kind: "account.decision", Severity: SeverityInfo, Title: subject, Body: body, Time: time.Now()}, s)
	m.Personal = true
	switch c.Type {
	case TypeSMTP:
		return d.sendSMTP(ctx, &c, m)
	case TypeSES:
		return d.sendSES(ctx, &c, m)
	}
	return ErrNoEmailChannel
}
