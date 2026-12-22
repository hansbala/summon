package mesh

import (
	"errors"
	"io"
	"net"
	"sync/atomic"
	"syscall"
)

// proxyStats describes a finished connection between a and b.
type proxyStats struct {
	aToB, bToA int64 // bytes copied in each direction
	first      int32 // which side stopped sending first: 1 for a, 2 for b
	err        error // why that side stopped, if it wasn't a clean end
}

// endedBy names the side that stopped sending first.
func (s proxyStats) endedBy(a, b string) string {
	if s.first == 2 {
		return b
	}
	return a
}

func (s proxyStats) errString() string {
	if s.err == nil {
		return ""
	}
	return s.err.Error()
}

// proxy copies bytes both ways until both directions end, then closes both
// connections. When one side finishes writing, the other side sees EOF but can
// still send its reply.
func proxy(a, b net.Conn) proxyStats {
	var st proxyStats
	var first atomic.Int32
	done := make(chan struct{}, 2)
	pipe := func(dst, src net.Conn, side int32, n *int64) {
		var err error
		*n, err = io.Copy(dst, src)
		if first.CompareAndSwap(0, side) && err != nil && !errors.Is(err, net.ErrClosed) && !errors.Is(err, syscall.EPIPE) {
			st.err = err
		}
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			cw.CloseWrite()
		} else {
			dst.Close()
		}
		done <- struct{}{}
	}
	go pipe(b, a, 1, &st.aToB)
	go pipe(a, b, 2, &st.bToA)
	<-done
	<-done
	a.Close()
	b.Close()
	st.first = first.Load()
	return st
}
