package server

import (
	"net/http"
	"time"

	imetrics "github.com/bgalush/snowys3/internal/metrics"
)

type accessLogWriter struct {
	http.ResponseWriter
	status      int
	bytes       int64
	wroteHeader bool
}

func (w *accessLogWriter) WriteHeader(code int) {
	if !w.wroteHeader {
		w.status = code
		w.wroteHeader = true
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *accessLogWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.wroteHeader = true
	}
	n, err := w.ResponseWriter.Write(p)
	w.bytes += int64(n)
	return n, err
}

func (w *accessLogWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func (s *Server) serveObserved(plane imetrics.Plane, w http.ResponseWriter, r *http.Request, serve func(http.ResponseWriter, *http.Request)) {
	if !s.cfg.Telemetry.AccessLog {
		s.Metrics.RecordHTTP(plane, w, r, serve)
		return
	}

	start := time.Now()
	aw := &accessLogWriter{ResponseWriter: w, status: http.StatusOK}
	s.Metrics.RecordHTTP(plane, aw, r, serve)
	durationMS := time.Since(start).Milliseconds()

	reqID := aw.Header().Get("X-Request-Id")
	if reqID == "" {
		reqID = aw.Header().Get("x-amz-request-id")
	}
	var remoteIP string
	if s.ProxyResolver != nil {
		remoteIP = s.ProxyResolver.ClientIP(r)
	} else {
		remoteIP = r.RemoteAddr
	}

	s.logger().InfoContext(r.Context(), "http request",
		"plane", string(plane),
		"method", r.Method,
		"path", r.URL.Path,
		"status", aw.status,
		"bytes", aw.bytes,
		"duration_ms", durationMS,
		"request_id", reqID,
		"remote_ip", remoteIP,
	)
}
