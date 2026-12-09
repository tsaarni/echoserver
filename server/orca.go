package server

// ORCA load reporting for Envoy's client-side weighted round robin load balancer.
// The report is sent in response headers or trailers and by the OpenRcaService gRPC service.

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	orcadata "github.com/tsaarni/echoserver/proto/xds/data/orca/v3"
	orcaservice "github.com/tsaarni/echoserver/proto/xds/service/orca/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

const (
	orcaHeader    = "endpoint-load-metrics"
	orcaBinHeader = "endpoint-load-metrics-bin"

	orcaMinOOBInterval     = 100 * time.Millisecond
	orcaDefaultOOBInterval = time.Second
)

// orcaDelivery says how the report is delivered.
type orcaDelivery struct {
	Header  string `json:"header"`  // Response header format: none, text, json, bin or native.
	Trailer string `json:"trailer"` // Response trailer format: none, text, json, bin or native.
	OOB     string `json:"oob"`     // Out-of-band stream: send, none or unimplemented.
}

// orcaConfig is the /orca resource.
type orcaConfig struct {
	Report *orcadata.OrcaLoadReport
	orcaDelivery

	// Encoded report, prepared when the configuration is set. Empty name means not sent.
	headerName, headerValue   string
	trailerName, trailerValue string
}

// orcaConfigJSON is the JSON representation of orcaConfig.
// The report uses the protobuf JSON mapping.
type orcaConfigJSON struct {
	Report json.RawMessage `json:"report"`
	orcaDelivery
}

var orcaProtoJSON = protojson.MarshalOptions{UseProtoNames: true}

func (c *orcaConfig) MarshalJSON() ([]byte, error) {
	report, err := orcaProtoJSON.Marshal(c.Report)
	if err != nil {
		return nil, err
	}
	return json.Marshal(orcaConfigJSON{Report: report, orcaDelivery: c.orcaDelivery})
}

// orcaCurrent holds the active configuration.
var orcaCurrent atomic.Pointer[orcaConfig]

func init() {
	cfg, _ := parseORCAConfig(nil)
	orcaCurrent.Store(cfg)
}

// parseORCAConfig decodes the configuration, applies defaults and validates it.
// Empty input returns the default configuration.
func parseORCAConfig(data []byte) (*orcaConfig, error) {
	var in orcaConfigJSON
	if len(bytes.TrimSpace(data)) > 0 {
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&in); err != nil {
			return nil, fmt.Errorf("invalid ORCA configuration: %w", err)
		}
		if dec.More() {
			return nil, errors.New("invalid ORCA configuration: unexpected data after JSON object")
		}
	}

	cfg := &orcaConfig{Report: &orcadata.OrcaLoadReport{}, orcaDelivery: in.orcaDelivery}
	if len(in.Report) > 0 && string(in.Report) != "null" {
		if err := protojson.Unmarshal(in.Report, cfg.Report); err != nil {
			return nil, fmt.Errorf("invalid report: %w", err)
		}
	}

	setting := func(name string, v *string, def string, allowed ...string) error {
		if *v == "" {
			*v = def
		}
		if !slices.Contains(allowed, *v) {
			return fmt.Errorf("invalid %s %q: must be one of %s", name, *v, strings.Join(allowed, ", "))
		}
		return nil
	}
	formats := []string{"none", "text", "json", "bin", "native"}
	if err := setting("header", &cfg.Header, "none", formats...); err != nil {
		return nil, err
	}
	if err := setting("trailer", &cfg.Trailer, "none", formats...); err != nil {
		return nil, err
	}
	if err := setting("oob", &cfg.OOB, "send", "send", "none", "unimplemented"); err != nil {
		return nil, err
	}

	if proto.Size(cfg.Report) > 0 {
		if cfg.Header != "none" {
			cfg.headerName, cfg.headerValue = orcaEncode(cfg.Report, cfg.Header)
		}
		if cfg.Trailer != "none" {
			cfg.trailerName, cfg.trailerValue = orcaEncode(cfg.Report, cfg.Trailer)
		}
	}

	return cfg, nil
}

// orcaText returns the report in Envoy's TEXT format, e.g. "cpu_utilization=0.5, rps_fractional=100".
// Zero fields are left out, as in the binary encoding.
func orcaText(report *orcadata.OrcaLoadReport) string {
	var parts []string
	add := func(name string, kind protoreflect.Kind, v protoreflect.Value) {
		s := strconv.FormatFloat(v.Float(), 'f', -1, 64)
		if kind == protoreflect.Uint64Kind { // Deprecated rps field.
			s = strconv.FormatUint(v.Uint(), 10)
		}
		parts = append(parts, name+"="+s)
	}
	m := report.ProtoReflect()
	fields := m.Descriptor().Fields()
	for i := range fields.Len() {
		fd := fields.Get(i)
		if !m.Has(fd) {
			continue
		}
		if !fd.IsMap() {
			add(string(fd.Name()), fd.Kind(), m.Get(fd))
			continue
		}
		entries := m.Get(fd).Map()
		keys := make([]string, 0, entries.Len())
		entries.Range(func(k protoreflect.MapKey, _ protoreflect.Value) bool {
			keys = append(keys, k.String())
			return true
		})
		sort.Strings(keys)
		for _, k := range keys {
			add(string(fd.Name())+"."+k, fd.MapValue().Kind(), entries.Get(protoreflect.ValueOfString(k).MapKey()))
		}
	}
	return strings.Join(parts, ", ")
}

// orcaEncode returns the header name and value for the report in the given format.
func orcaEncode(report *orcadata.OrcaLoadReport, format string) (string, string) {
	switch format {
	case "json":
		data, _ := orcaProtoJSON.Marshal(report)
		// protojson output has random whitespace, compact it for a stable header.
		var buf bytes.Buffer
		_ = json.Compact(&buf, data)
		return orcaHeader, "JSON " + buf.String()
	case "bin":
		return orcaHeader, "BIN " + base64.StdEncoding.EncodeToString(orcaMarshal(report))
	case "native":
		// Padded base64: Envoy before 1.40 rejects unpadded values.
		return orcaBinHeader, base64.StdEncoding.EncodeToString(orcaMarshal(report))
	default:
		return orcaHeader, "TEXT " + orcaText(report)
	}
}

func orcaMarshal(report *orcadata.OrcaLoadReport) []byte {
	data, _ := proto.MarshalOptions{Deterministic: true}.Marshal(report)
	return data
}

// orcaMiddleware attaches the load report to HTTP and gRPC responses.
func orcaMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cfg := orcaCurrent.Load()
		if cfg.headerName == "" && cfg.trailerName == "" {
			next.ServeHTTP(w, r)
			return
		}

		ow := &orcaResponseWriter{ResponseWriter: w, r: r, cfg: cfg}
		next.ServeHTTP(ow, r)
		ow.finish()
	})
}

// orcaResponseWriter adds the load report to response headers, trailers or both.
type orcaResponseWriter struct {
	http.ResponseWriter
	r           *http.Request
	cfg         *orcaConfig
	wroteHeader bool
	hijacked    bool
}

func (w *orcaResponseWriter) WriteHeader(code int) {
	// 1xx responses may be followed by the final response.
	if !w.wroteHeader && code >= 200 {
		w.wroteHeader = true
		h := w.Header()
		// A header set by the handler, e.g. by /status/{code}, takes precedence.
		if w.cfg.headerName != "" && h.Get(w.cfg.headerName) == "" {
			h.Set(w.cfg.headerName, w.cfg.headerValue)
		}
		// Declared trailers keep Go from adding Content-Length to short bodies, which would drop the trailer.
		if w.cfg.trailerName != "" {
			h.Add("Trailer", w.cfg.trailerName)
			if w.r.ProtoMajor == 1 {
				h.Del("Content-Length")
			}
		}
	}
	w.ResponseWriter.WriteHeader(code)
}

// finish sets the trailer after the handler has written the body.
func (w *orcaResponseWriter) finish() {
	if w.hijacked || w.cfg.trailerName == "" {
		return
	}
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	w.Header().Set(w.cfg.trailerName, w.cfg.trailerValue)
}

func (w *orcaResponseWriter) Write(data []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(data)
}

func (w *orcaResponseWriter) Flush() {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *orcaResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

// Hijack is used by the WebSocket handler. Hijacked responses carry no load report.
func (w *orcaResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hj, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("hijack not supported")
	}
	w.hijacked = true
	return hj.Hijack()
}

// orcaHandler serves the /orca resource.
func orcaHandler(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeORCAConfig(w, orcaCurrent.Load())
	case http.MethodPut:
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "Error reading body", http.StatusBadRequest)
			return
		}
		cfg, err := parseORCAConfig(body)
		if err != nil {
			// #nosec G705 // gosec: XSS via taint analysis
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		orcaCurrent.Store(cfg)
		// #nosec G706 // gosec: Log injection via taint analysis
		slog.Info("ORCA configuration updated", "config", string(body))
		writeORCAConfig(w, cfg)
	case http.MethodDelete:
		cfg, _ := parseORCAConfig(nil)
		orcaCurrent.Store(cfg)
		slog.Info("ORCA configuration reset")
		w.WriteHeader(http.StatusNoContent)
	default:
		w.Header().Set("Allow", "GET, PUT, DELETE")
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
	}
}

func writeORCAConfig(w http.ResponseWriter, cfg *orcaConfig) {
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		http.Error(w, "Error encoding configuration", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(data)
}

// orcaOOBService implements out-of-band load reporting.
type orcaOOBService struct {
	orcaservice.UnimplementedOpenRcaServiceServer
}

// StreamCoreMetrics sends the load report at the interval requested by the client.
// The configuration is re-read on every tick, so changes apply to open streams.
func (orcaOOBService) StreamCoreMetrics(req *orcaservice.OrcaLoadReportRequest, stream grpc.ServerStreamingServer[orcadata.OrcaLoadReport]) error {
	interval := req.GetReportInterval().AsDuration()
	switch {
	case interval <= 0:
		interval = orcaDefaultOOBInterval
	case interval < orcaMinOOBInterval:
		interval = orcaMinOOBInterval
	}
	slog.Debug("ORCA OOB stream started", "interval", interval)

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		cfg := orcaCurrent.Load()
		switch cfg.OOB {
		case "unimplemented":
			return status.Error(codes.Unimplemented, "ORCA out-of-band reporting is disabled")
		case "send":
			if proto.Size(cfg.Report) > 0 {
				if err := stream.Send(cfg.Report); err != nil {
					return err
				}
			}
		}
		select {
		case <-stream.Context().Done():
			return nil
		case <-ticker.C:
		}
	}
}
