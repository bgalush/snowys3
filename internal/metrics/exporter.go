package metrics

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"time"

	prom "github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/common/expfmt"
)

// WritePrometheus writes all SnowyS3 and Go runtime metrics in Prometheus text format 0.0.4.
func (r *Registry) WritePrometheus(w io.Writer) error {
	gatherer := prom.Gatherer(nil)
	if r != nil && r.promReg != nil {
		gatherer = r.promReg
	} else {
		empty := prom.NewRegistry()
		empty.MustRegister(collectors.NewGoCollector())
		gatherer = empty
	}

	families, err := gatherer.Gather()
	if err != nil {
		return fmt.Errorf("gather prometheus metrics: %w", err)
	}

	var buf bytes.Buffer
	for _, mf := range families {
		if _, err := expfmt.MetricFamilyToText(&buf, mf); err != nil {
			return fmt.Errorf("encode prometheus metric family %s: %w", mf.GetName(), err)
		}
	}

	_, err = w.Write(buf.Bytes())
	return err
}

// RecordHTTP executes serve while capturing the HTTP status code and duration on plane.
func (r *Registry) RecordHTTP(plane Plane, w http.ResponseWriter, req *http.Request, serve func(http.ResponseWriter, *http.Request)) {
	if r == nil {
		serve(w, req)
		return
	}

	start := time.Now()
	rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
	completed := false
	defer func() {
		if !completed {
			// Aborted mid-stream (e.g. panic(http.ErrAbortHandler)) or unexpected panic:
			// record as 5xx while letting the panic propagate to net/http.
			r.RecordHTTPRequest(plane, req.Method, http.StatusInternalServerError, time.Since(start))
		}
	}()
	serve(rec, req)
	completed = true
	r.RecordHTTPRequest(plane, req.Method, rec.status, time.Since(start))
}

// InstrumentHTTP wraps next to record HTTP request counts and durations on plane.
func (r *Registry) InstrumentHTTP(plane Plane, next http.Handler) http.Handler {
	if r == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.RecordHTTP(plane, w, req, next.ServeHTTP)
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
}

func (sr *statusRecorder) WriteHeader(code int) {
	if !sr.wroteHeader {
		sr.status = code
		sr.wroteHeader = true
	}
	sr.ResponseWriter.WriteHeader(code)
}

func (sr *statusRecorder) Write(p []byte) (int, error) {
	if !sr.wroteHeader {
		sr.wroteHeader = true
	}
	return sr.ResponseWriter.Write(p)
}

func (sr *statusRecorder) Unwrap() http.ResponseWriter {
	return sr.ResponseWriter
}
