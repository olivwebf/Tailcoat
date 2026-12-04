package api

import (
	"context"
	"errors"

	"github.com/olivwebf/tailcoat/internal/helper"
	"github.com/olivwebf/tailcoat/internal/logs"
)

// HelperContainerLogs reads container logs through the helper. It is the
// agent's only way to them.
//
// Each request carries who asked, taken from the request's context, and the
// log source's ID from the agent's config. The helper looks the ID up in
// the config it reads itself.
type HelperContainerLogs struct {
	Runner ActionRunner
	// Slots, if set, bounds how many readings are in progress at once.
	// Each one makes the helper, as root, pull thousands of lines out of
	// Docker. A request waits its turn, and stops waiting if its client
	// goes away.
	Slots chan struct{}
}

// NewContainerLogSlots returns room for the few container log readings the
// agent will have in progress at once.
func NewContainerLogSlots() chan struct{} { return make(chan struct{}, 2) }

// ContainerLogs implements logs.ContainerReader.
func (h HelperContainerLogs) ContainerLogs(ctx context.Context, q logs.ContainerQuery) (logs.ContainerResult, error) {
	if h.Slots != nil {
		select {
		case h.Slots <- struct{}{}:
			defer func() { <-h.Slots }()
		case <-ctx.Done():
			return logs.ContainerResult{}, ctx.Err()
		}
	}
	resp, err := h.Runner.Do(helper.Request{
		Op:       helper.OpContainerLogs,
		Who:      whoFrom(ctx),
		LogID:    q.LogID,
		Limit:    q.Limit,
		BeforeNS: q.BeforeNS,
		Depth:    q.Depth,
		AfterNS:  q.AfterNS,
	})
	if err != nil {
		return logs.ContainerResult{}, err
	}
	if !resp.OK {
		return logs.ContainerResult{}, errors.New("the helper refused")
	}
	out := logs.ContainerResult{More: resp.More, NowNS: resp.NowNS, Lines: make([]logs.ContainerLine, 0, len(resp.LogLines))}
	for _, l := range resp.LogLines {
		out.Lines = append(out.Lines, logs.ContainerLine{TimeNS: l.TimeNS, Depth: l.Depth, Text: l.Text, Truncated: l.Truncated})
	}
	return out, nil
}
