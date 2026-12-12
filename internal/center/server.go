package center

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"strconv"
	"time"
)

const (
	maxEnrollBody = 64 << 10
	maxReportBody = 256 << 10
)

// Server is the center's HTTPS interface for agents. Enrollment is the one
// call made without a client certificate; it needs a one-time token. Every
// other call is mutual TLS and acts only on the host the certificate names.
//
// There is no call that accepts pack content. Packs enter the center as
// files an operator signed elsewhere (Store.AddPack) and leave it unchanged.
type Server struct {
	Store *Store
	CA    *CA
	// Now is the clock. Nil means time.Now.
	Now func() time.Time
}

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// TLSConfig returns the listener configuration: the center's server
// certificate from dir, and client certificates checked against the
// center's own authority when one is presented.
func TLSConfig(dir string, ca *CA) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(filepath.Join(dir, serverCertFile), filepath.Join(dir, serverKeyFile))
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.VerifyClientCertIfGiven,
		ClientCAs:    ca.Pool(),
	}, nil
}

// EnrollRequest is the body of POST /v1/enroll.
type EnrollRequest struct {
	Token string `json:"token"`
	// CSR is a DER PKCS#10 request. The private key never leaves the host.
	CSR []byte `json:"csr"`
	HostInfo
}

// EnrollResponse carries the issued client certificate.
type EnrollResponse struct {
	Host        string `json:"host"`
	Certificate string `json:"certificate"`
	CA          string `json:"ca"`
}

// CheckInResponse answers POST /v1/checkin.
type CheckInResponse struct {
	Host  string `json:"host"`
	State string `json:"state"`
	// PackSequence is the sequence number of the pack the center holds for
	// this host, or 0 when it holds none.
	PackSequence uint64 `json:"pack_sequence"`
}

// RenewRequest is the body of POST /v1/renew. The host is identified by
// its existing mTLS certificate; no token is needed.
type RenewRequest struct {
	CSR []byte `json:"csr"`
}

// Handler returns the HTTP handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/enroll", s.enroll)
	mux.HandleFunc("POST /v1/checkin", s.host(s.checkIn))
	mux.HandleFunc("POST /v1/cases", s.host(s.reportCase))
	mux.HandleFunc("GET /v1/pack", s.host(s.pack))
	mux.HandleFunc("POST /v1/renew", s.host(s.renew))
	return mux
}

// CheckInHandler returns the part of the interface the fleet watcher reuses
// (SPEC.md section 13.1): enrollment, and POST /v1/checkin behind the same
// mutual-TLS host check, with the request handed to checkIn. The host name
// checkIn receives comes from the verified client certificate. This handler
// has no pack call and no case call: a watcher built on it holds no pack and
// has nothing to hand to a host.
func (s *Server) CheckInHandler(checkIn func(w http.ResponseWriter, r *http.Request, host string)) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/enroll", s.enroll)
	mux.HandleFunc("POST /v1/checkin", s.host(checkIn))
	mux.HandleFunc("POST /v1/renew", s.host(s.renew))
	return mux
}

func reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

// fail answers with a fixed message. Nothing a caller sent is echoed back.
func fail(w http.ResponseWriter, status int, msg string) {
	reply(w, status, map[string]string{"error": msg})
}

func failFor(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrBadToken):
		fail(w, http.StatusForbidden, "enrollment refused")
	case errors.Is(err, ErrBadCSR):
		fail(w, http.StatusBadRequest, "certificate request refused")
	case errors.Is(err, ErrBadReport), errors.Is(err, ErrBadHost):
		fail(w, http.StatusBadRequest, "report refused")
	case errors.Is(err, ErrCaseConflict):
		fail(w, http.StatusConflict, "case conflict")
	case errors.Is(err, ErrCasesFull):
		fail(w, http.StatusInsufficientStorage, "too many cases")
	case errors.Is(err, ErrUnknownHost), errors.Is(err, ErrNotThisHost):
		fail(w, http.StatusForbidden, "host not enrolled")
	default:
		fail(w, http.StatusInternalServerError, "internal error")
	}
}

func readBody(w http.ResponseWriter, r *http.Request, limit int64, v any) bool {
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if err != nil {
		fail(w, http.StatusRequestEntityTooLarge, "body too large")
		return false
	}
	if err := decodeStrict(data, v); err != nil {
		fail(w, http.StatusBadRequest, "malformed body")
		return false
	}
	return true
}

// host wraps a handler that needs an enrolled host. The host name comes from
// the verified client certificate and from nowhere else: no header, query
// string, or body field can name another host.
func (s *Server) host(next func(http.ResponseWriter, *http.Request, string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var leaf *x509.Certificate
		if r.TLS != nil && len(r.TLS.VerifiedChains) > 0 && len(r.TLS.VerifiedChains[0]) > 0 {
			leaf = r.TLS.VerifiedChains[0][0]
		}
		if leaf == nil {
			fail(w, http.StatusUnauthorized, "client certificate required")
			return
		}
		name, err := s.Store.Authenticate(leaf)
		if err != nil {
			failFor(w, err)
			return
		}
		next(w, r, name)
	}
}

func (s *Server) enroll(w http.ResponseWriter, r *http.Request) {
	if r.TLS == nil {
		fail(w, http.StatusForbidden, "enrollment refused")
		return
	}
	var req EnrollRequest
	if !readBody(w, r, maxEnrollBody, &req) {
		return
	}
	h, cert, err := s.Store.Enroll(s.CA, req.Token, req.CSR, req.HostInfo, s.now())
	if err != nil {
		failFor(w, err)
		return
	}
	reply(w, http.StatusOK, EnrollResponse{
		Host:        h.Name,
		Certificate: string(pemBlock("CERTIFICATE", cert.Raw)),
		CA:          string(s.CA.CertPEM()),
	})
}

func (s *Server) checkIn(w http.ResponseWriter, r *http.Request, host string) {
	var info HostInfo
	if !readBody(w, r, maxReportBody, &info) {
		return
	}
	now := s.now()
	h, err := s.Store.CheckIn(host, info, now)
	if err != nil {
		failFor(w, err)
		return
	}
	resp := CheckInResponse{Host: h.Name, State: s.Store.State(h, now)}
	if _, pi, _, err := s.Store.Pack(host, 0); err == nil {
		resp.PackSequence = pi.Sequence
	}
	reply(w, http.StatusOK, resp)
}

func (s *Server) reportCase(w http.ResponseWriter, r *http.Request, host string) {
	var c CaseRecord
	if !readBody(w, r, maxReportBody, &c) {
		return
	}
	if err := s.Store.ReportCase(host, c); err != nil {
		failFor(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) pack(w http.ResponseWriter, r *http.Request, host string) {
	var after uint64
	if v := r.URL.Query().Get("after"); v != "" {
		n, err := strconv.ParseUint(v, 10, 64)
		if err != nil {
			fail(w, http.StatusBadRequest, "malformed sequence number")
			return
		}
		after = n
	}
	raw, info, ok, err := s.Store.Pack(host, after)
	if err != nil {
		failFor(w, err)
		return
	}
	if !ok {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Pack-Sequence", strconv.FormatUint(info.Sequence, 10))
	w.Write(raw)
}

func (s *Server) renew(w http.ResponseWriter, r *http.Request, host string) {
	var req RenewRequest
	if !readBody(w, r, maxEnrollBody, &req) {
		return
	}
	cert, err := s.CA.IssueClient(host, req.CSR, s.now())
	if err != nil {
		failFor(w, ErrBadCSR)
		return
	}
	// The new certificate replaces the one the host asked with, or it would
	// speak for no one (Authenticate checks the recorded fingerprint).
	if err := s.Store.Renew(host, r.TLS.VerifiedChains[0][0], cert); err != nil {
		failFor(w, err)
		return
	}
	reply(w, http.StatusOK, EnrollResponse{
		Host:        host,
		Certificate: string(pemBlock("CERTIFICATE", cert.Raw)),
		CA:          string(s.CA.CertPEM()),
	})
}
