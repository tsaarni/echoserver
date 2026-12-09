//go:build e2e

package e2e

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"

	pb "github.com/tsaarni/echoserver/proto"
	orcadata "github.com/tsaarni/echoserver/proto/xds/data/orca/v3"
	orcaservice "github.com/tsaarni/echoserver/proto/xds/service/orca/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"
)

// putORCA replaces the ORCA configuration and resets it when the test ends.
func (s *E2ETestSuite) putORCA(config string) {
	resp, err := s.makeHTTPRequest(http.MethodPut, "/orca", strings.NewReader(config))
	s.Require().NoError(err)
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	s.Require().Equal(http.StatusOK, resp.StatusCode, string(body))
	s.T().Cleanup(func() {
		resp, err := s.makeHTTPRequest(http.MethodDelete, "/orca", nil)
		s.Require().NoError(err)
		resp.Body.Close()
	})
}

func (s *E2ETestSuite) getHeaders(path string) http.Header {
	resp, err := s.makeHTTPRequest(http.MethodGet, path, nil)
	s.Require().NoError(err)
	resp.Body.Close()
	return resp.Header
}

func (s *E2ETestSuite) TestORCAResource() {
	// Defaults.
	resp, err := s.makeHTTPRequest(http.MethodGet, "/orca", nil)
	s.Require().NoError(err)
	s.Equal(http.StatusOK, resp.StatusCode)
	s.Equal("application/json", resp.Header.Get("Content-Type"))
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	s.JSONEq(`{"report": {}, "header": "none", "trailer": "none", "oob": "send"}`, string(body))

	// No per-request report by default, even with a report set.
	s.putORCA(`{"report": {"cpu_utilization": 0.5}}`)
	s.Empty(s.getHeaders("/").Get("endpoint-load-metrics"))

	// PUT replaces the resource and returns it with defaults filled in.
	resp, err = s.makeHTTPRequest(http.MethodPut, "/orca", strings.NewReader(`{"report": {"eps": 1}, "trailer": "text"}`))
	s.Require().NoError(err)
	var cfg map[string]any
	s.Require().NoError(json.NewDecoder(resp.Body).Decode(&cfg))
	resp.Body.Close()
	s.Equal(map[string]any{"eps": 1.0}, cfg["report"])
	s.Equal("none", cfg["header"])
	s.Equal("text", cfg["trailer"])
	s.Equal("send", cfg["oob"])

	// Invalid configurations are rejected.
	for _, body := range []string{
		`{"report": {"bogus": 1}}`,
		`{"report": {"cpu_utilization": "high"}}`,
		`{"unknown": 1}`,
		`{"header": "xml"}`,
		`{"trailer": "both"}`,
		`{"oob": "maybe"}`,
		`not json`,
	} {
		resp, err := s.makeHTTPRequest(http.MethodPut, "/orca", strings.NewReader(body))
		s.Require().NoError(err)
		resp.Body.Close()
		s.Equal(http.StatusBadRequest, resp.StatusCode, body)
	}

	resp, err = s.makeHTTPRequest(http.MethodPost, "/orca", nil)
	s.Require().NoError(err)
	resp.Body.Close()
	s.Equal(http.StatusMethodNotAllowed, resp.StatusCode)
	s.Equal("GET, PUT, DELETE", resp.Header.Get("Allow"))

	// DELETE resets to defaults.
	resp, err = s.makeHTTPRequest(http.MethodDelete, "/orca", nil)
	s.Require().NoError(err)
	resp.Body.Close()
	s.Equal(http.StatusNoContent, resp.StatusCode)
	resp, err = s.makeHTTPRequest(http.MethodGet, "/orca", nil)
	s.Require().NoError(err)
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	s.JSONEq(`{"report": {}, "header": "none", "trailer": "none", "oob": "send"}`, string(body))
}

func (s *E2ETestSuite) TestORCAFormats() {
	report := `{"cpu_utilization": 0.5, "rps_fractional": 1000000, "eps": 0, "utilization": {"b": 0.2, "a": 0.1}, "named_metrics": {"m": -1}}`
	expected, err := proto.MarshalOptions{Deterministic: true}.Marshal(&orcadata.OrcaLoadReport{
		CpuUtilization: 0.5,
		RpsFractional:  1000000,
		Utilization:    map[string]float64{"a": 0.1, "b": 0.2},
		NamedMetrics:   map[string]float64{"m": -1},
	})
	s.Require().NoError(err)
	put := func(format string) {
		s.putORCA(`{"header": "` + format + `", "report": ` + report + `}`)
	}

	put("text")
	s.Equal("TEXT cpu_utilization=0.5, utilization.a=0.1, utilization.b=0.2, rps_fractional=1000000, named_metrics.m=-1",
		s.getHeaders("/").Get("endpoint-load-metrics"))

	put("json")
	value := s.getHeaders("/").Get("endpoint-load-metrics")
	s.Require().True(strings.HasPrefix(value, "JSON "), value)
	// Zero fields are left out, as in the binary encoding.
	s.JSONEq(`{"cpu_utilization": 0.5, "rps_fractional": 1000000, "utilization": {"a": 0.1, "b": 0.2}, "named_metrics": {"m": -1}}`,
		strings.TrimPrefix(value, "JSON "))

	put("bin")
	s.Equal("BIN "+base64.StdEncoding.EncodeToString(expected), s.getHeaders("/").Get("endpoint-load-metrics"))

	put("native")
	h := s.getHeaders("/")
	s.Empty(h.Get("endpoint-load-metrics"))
	s.Equal(base64.StdEncoding.EncodeToString(expected), h.Get("endpoint-load-metrics-bin"))

	// A header set by the handler is not overridden.
	put("text")
	s.Equal("TEXT bogus=1", s.getHeaders("/status/200?endpoint-load-metrics=TEXT%20bogus%3D1").Get("endpoint-load-metrics"))
}

func (s *E2ETestSuite) TestORCATrailers() {
	readTrailer := func(resp *http.Response) http.Header {
		_, err := io.Copy(io.Discard, resp.Body)
		s.Require().NoError(err)
		resp.Body.Close()
		return resp.Trailer
	}

	s.putORCA(`{"trailer": "text", "report": {"cpu_utilization": 0.5}}`)

	// HTTP/1.1, including a response that sets Content-Length.
	for _, path := range []string{"/", "/download?bytes=100000", "/status/503"} {
		resp, err := s.makeHTTPRequest(http.MethodGet, path, nil)
		s.Require().NoError(err)
		s.Empty(resp.Header.Get("endpoint-load-metrics"), path)
		s.Equal("TEXT cpu_utilization=0.5", readTrailer(resp).Get("endpoint-load-metrics"), path)
	}

	// HTTP/2.
	h2Client := &http.Client{Transport: &http.Transport{
		TLSClientConfig:   s.httpsClient.Transport.(*http.Transport).TLSClientConfig,
		ForceAttemptHTTP2: true,
	}}
	resp, err := h2Client.Get("https://" + httpsAddr + "/")
	s.Require().NoError(err)
	s.Equal(2, resp.ProtoMajor)
	s.Equal("TEXT cpu_utilization=0.5", readTrailer(resp).Get("endpoint-load-metrics"))

	// Both: header and trailer, with the header from the handler taking precedence.
	s.putORCA(`{"header": "text", "trailer": "text", "report": {"cpu_utilization": 0.5}}`)
	resp, err = s.makeHTTPRequest(http.MethodGet, "/status/200?endpoint-load-metrics=TEXT%20cpu_utilization%3D0.9", nil)
	s.Require().NoError(err)
	s.Equal("TEXT cpu_utilization=0.9", resp.Header.Get("endpoint-load-metrics"))
	s.Equal("TEXT cpu_utilization=0.5", readTrailer(resp).Get("endpoint-load-metrics"))

	// Different formats in header and trailer.
	s.putORCA(`{"header": "text", "trailer": "native", "report": {"cpu_utilization": 0.5}}`)
	resp, err = s.makeHTTPRequest(http.MethodGet, "/", nil)
	s.Require().NoError(err)
	s.Equal("TEXT cpu_utilization=0.5", resp.Header.Get("endpoint-load-metrics"))
	s.Empty(resp.Header.Get("endpoint-load-metrics-bin"))
	s.NotEmpty(readTrailer(resp).Get("endpoint-load-metrics-bin"))
}

func (s *E2ETestSuite) TestORCAGRPCPerCall() {
	client := s.createEchoServiceClient(false, false)
	expected, err := proto.Marshal(&orcadata.OrcaLoadReport{CpuUtilization: 0.5})
	s.Require().NoError(err)

	for _, tc := range []struct{ header, trailer string }{{"native", "none"}, {"none", "native"}, {"native", "native"}} {
		s.putORCA(`{"header": "` + tc.header + `", "trailer": "` + tc.trailer + `", "report": {"cpu_utilization": 0.5}}`)
		var header, trailer metadata.MD
		_, err := client.Echo(context.Background(), &pb.EchoRequest{Message: "hello"}, grpc.Header(&header), grpc.Trailer(&trailer))
		s.Require().NoError(err)

		// gRPC decodes -bin metadata.
		var want []string
		if tc.header == "native" {
			want = []string{string(expected)}
		}
		s.Equal(want, header.Get("endpoint-load-metrics-bin"), tc)
		want = nil
		if tc.trailer == "native" {
			want = []string{string(expected)}
		}
		s.Equal(want, trailer.Get("endpoint-load-metrics-bin"), tc)
	}
}

func (s *E2ETestSuite) TestORCAOutOfBand() {
	client := orcaservice.NewOpenRcaServiceClient(s.grpcConnH2c)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	s.putORCA(`{"report": {"cpu_utilization": 0.5, "rps_fractional": 10}}`)
	stream, err := client.StreamCoreMetrics(ctx, &orcaservice.OrcaLoadReportRequest{ReportInterval: durationpb.New(100 * time.Millisecond)})
	s.Require().NoError(err)

	start := time.Now()
	for range 3 {
		report, err := stream.Recv()
		s.Require().NoError(err)
		s.True(proto.Equal(&orcadata.OrcaLoadReport{CpuUtilization: 0.5, RpsFractional: 10}, report))
	}
	s.Less(time.Since(start), time.Second)

	// Changes apply to the open stream.
	s.putORCA(`{"report": {"cpu_utilization": 0.9, "rps_fractional": 10}}`)
	for {
		report, err := stream.Recv()
		s.Require().NoError(err)
		if report.CpuUtilization == 0.9 {
			break
		}
	}

	// Silent: the stream stays open but nothing is sent.
	s.putORCA(`{"oob": "none", "report": {"cpu_utilization": 0.5}}`)
	silentCtx, silentCancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer silentCancel()
	silent, err := client.StreamCoreMetrics(silentCtx, &orcaservice.OrcaLoadReportRequest{ReportInterval: durationpb.New(100 * time.Millisecond)})
	s.Require().NoError(err)
	_, err = silent.Recv()
	s.Equal(codes.DeadlineExceeded, status.Code(err))

	// Unimplemented ends the open stream and rejects new ones.
	s.putORCA(`{"oob": "unimplemented"}`)
	for {
		_, err := stream.Recv()
		if err != nil {
			s.Equal(codes.Unimplemented, status.Code(err))
			break
		}
	}
	stream, err = client.StreamCoreMetrics(ctx, &orcaservice.OrcaLoadReportRequest{})
	s.Require().NoError(err)
	_, err = stream.Recv()
	s.Equal(codes.Unimplemented, status.Code(err))
}
