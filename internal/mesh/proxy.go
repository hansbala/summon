package mesh

import (
	"io"
	"net"
)

// proxy copies bytes both ways until both directions end, then closes both
// connections. When one side finishes writing, the other side sees EOF but can
// still send its reply.
func proxy(a, b net.Conn) {
	done := make(chan struct{}, 2)
	pipe := func(dst, src net.Conn) {
		io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			cw.CloseWrite()
		} else {
			dst.Close()
		}
		done <- struct{}{}
	}
	go pipe(a, b)
	go pipe(b, a)
	<-done
	<-done
	a.Close()
	b.Close()
}
