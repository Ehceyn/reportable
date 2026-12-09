// Package osvreplay lets tests run the real vulnerability scanner without a
// network. It is an http.RoundTripper that answers OSV API requests from
// files recorded earlier, and that can record those files from the live API.
//
// Recordings are stored per question, not per request: one file for each
// package queried and one for each vulnerability fetched. The scanner is free
// to batch and order its requests differently from one version to the next
// without invalidating them.
package osvreplay

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// Transport answers OSV API requests from recordings in Dir.
type Transport struct {
	// Dir holds the recordings.
	Dir string
	// Record, when true, sends requests to the live API through Base and
	// saves the answers. When false, nothing leaves the machine.
	Record bool
	// Base is the transport used when recording. Nil means
	// http.DefaultTransport.
	Base http.RoundTripper

	mu      sync.Mutex
	missing []string
}

// Missing lists the questions for which no recording was found. A test
// should fail if it is not empty.
func (t *Transport) Missing() []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]string(nil), t.missing...)
}

func (t *Transport) noteMissing(what string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	// The scanner retries a failed request, so the same question can be
	// asked several times.
	for _, m := range t.missing {
		if m == what {
			return
		}
	}
	t.missing = append(t.missing, what)
}

// RoundTrip implements http.RoundTripper.
func (t *Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	path := req.URL.Path
	switch {
	case req.Method == http.MethodPost && strings.HasSuffix(path, "/v1/querybatch"):
		return t.queryBatch(req)
	case req.Method == http.MethodGet && strings.Contains(path, "/v1/vulns/"):
		return t.vuln(req)
	}
	if t.Record {
		return t.base().RoundTrip(req)
	}
	t.noteMissing(req.Method + " " + req.URL.String())
	return nil, fmt.Errorf("osvreplay: unexpected request %s %s; only OSV batch queries and vulnerability lookups are replayed", req.Method, req.URL)
}

func (t *Transport) base() http.RoundTripper {
	if t.Base != nil {
		return t.Base
	}
	return http.DefaultTransport
}

type batchRequest struct {
	Queries []json.RawMessage `json:"queries"`
}

type batchResponse struct {
	Results []json.RawMessage `json:"results"`
}

type queryRecording struct {
	Query  json.RawMessage `json:"query"`
	Result json.RawMessage `json:"result"`
}

func (t *Transport) queryBatch(req *http.Request) (*http.Response, error) {
	body, err := io.ReadAll(req.Body)
	_ = req.Body.Close()
	if err != nil {
		return nil, err
	}
	var in batchRequest
	if err := json.Unmarshal(body, &in); err != nil {
		return nil, fmt.Errorf("osvreplay: batch request is not JSON: %w", err)
	}

	if t.Record {
		fwd := req.Clone(req.Context())
		fwd.Body = io.NopCloser(bytes.NewReader(body))
		fwd.ContentLength = int64(len(body))
		resp, err := t.base().RoundTrip(fwd)
		if err != nil {
			return nil, err
		}
		respBody, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			return nil, err
		}
		if resp.StatusCode == http.StatusOK {
			var out batchResponse
			if err := json.Unmarshal(respBody, &out); err != nil {
				return nil, fmt.Errorf("osvreplay: batch response is not JSON: %w", err)
			}
			if len(out.Results) != len(in.Queries) {
				return nil, fmt.Errorf("osvreplay: %d queries but %d results", len(in.Queries), len(out.Results))
			}
			for i, q := range in.Queries {
				canon, key, err := canonical(q)
				if err != nil {
					return nil, err
				}
				rec, err := json.MarshalIndent(queryRecording{Query: canon, Result: out.Results[i]}, "", "  ")
				if err != nil {
					return nil, err
				}
				if err := t.write(filepath.Join("queries", key+".json"), rec); err != nil {
					return nil, err
				}
			}
		}
		resp.Body = io.NopCloser(bytes.NewReader(respBody))
		resp.ContentLength = int64(len(respBody))
		return resp, nil
	}

	out := batchResponse{Results: make([]json.RawMessage, 0, len(in.Queries))}
	for _, q := range in.Queries {
		canon, key, err := canonical(q)
		if err != nil {
			return nil, err
		}
		data, err := os.ReadFile(filepath.Join(t.Dir, "queries", key+".json"))
		if errors.Is(err, os.ErrNotExist) {
			t.noteMissing("query " + string(canon))
			return jsonResponse(req, http.StatusInternalServerError, []byte(`{"code":13,"message":"osvreplay: no recording for this query"}`)), nil
		}
		if err != nil {
			return nil, err
		}
		var rec queryRecording
		if err := json.Unmarshal(data, &rec); err != nil {
			return nil, fmt.Errorf("osvreplay: recording %s is damaged: %w", key, err)
		}
		out.Results = append(out.Results, rec.Result)
	}
	respBody, err := json.Marshal(out)
	if err != nil {
		return nil, err
	}
	return jsonResponse(req, http.StatusOK, respBody), nil
}

func (t *Transport) vuln(req *http.Request) (*http.Response, error) {
	id := req.URL.Path[strings.LastIndex(req.URL.Path, "/")+1:]
	name := filepath.Join("vulns", fileSafe(id)+".json")

	if t.Record {
		resp, err := t.base().RoundTrip(req)
		if err != nil {
			return nil, err
		}
		respBody, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			return nil, err
		}
		if resp.StatusCode == http.StatusOK {
			if err := t.write(name, respBody); err != nil {
				return nil, err
			}
		}
		resp.Body = io.NopCloser(bytes.NewReader(respBody))
		resp.ContentLength = int64(len(respBody))
		return resp, nil
	}

	data, err := os.ReadFile(filepath.Join(t.Dir, name))
	if errors.Is(err, os.ErrNotExist) {
		t.noteMissing("vulnerability " + id)
		return jsonResponse(req, http.StatusNotFound, []byte(`{"code":5,"message":"osvreplay: no recording for this vulnerability"}`)), nil
	}
	if err != nil {
		return nil, err
	}
	return jsonResponse(req, http.StatusOK, data), nil
}

func (t *Transport) write(rel string, data []byte) error {
	path := filepath.Join(t.Dir, rel)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o644)
}

// canonical returns a query in a stable JSON form (sorted keys, no spare
// whitespace) and the file name derived from it.
func canonical(q json.RawMessage) (json.RawMessage, string, error) {
	var v any
	if err := json.Unmarshal(q, &v); err != nil {
		return nil, "", fmt.Errorf("osvreplay: query is not JSON: %w", err)
	}
	canon, err := json.Marshal(v)
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(canon)
	return canon, hex.EncodeToString(sum[:8]), nil
}

func fileSafe(id string) string {
	var b strings.Builder
	for _, r := range id {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
			b.WriteRune(r)
		default:
			b.WriteRune('_')
		}
	}
	return b.String()
}

func jsonResponse(req *http.Request, status int, body []byte) *http.Response {
	return &http.Response{
		Status:        fmt.Sprintf("%d %s", status, http.StatusText(status)),
		StatusCode:    status,
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        http.Header{"Content-Type": []string{"application/json"}},
		Body:          io.NopCloser(bytes.NewReader(body)),
		ContentLength: int64(len(body)),
		Request:       req,
	}
}
