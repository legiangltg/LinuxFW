//go:build !linux

package nfq

import "fmt"

type Engine struct {
	QueueNum uint16
}

func Open(queueNum uint16) (*Engine, error) {
	return nil, fmt.Errorf("NFQUEUE is only supported on Linux")
}

func (e *Engine) Close() {}

func (e *Engine) Run(stopCh <-chan struct{}, handler func(PacketEvent) bool) error {
	<-stopCh
	return nil
}
