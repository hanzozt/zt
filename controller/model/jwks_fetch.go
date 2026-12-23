package model

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"time"

	"github.com/hanzozt/jwks"
)

const (
	// jwksTimeout bounds one key fetch, body included. Token checks for the
	// issuer wait on the fetch.
	jwksTimeout  = 5 * time.Second
	jwksMaxBytes = 1 << 20
)

var jwksClient = &http.Client{
	Timeout: jwksTimeout,
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		if via[0].URL.Scheme == "https" && req.URL.Scheme != "https" {
			return errors.New("refused a redirect from https to " + req.URL.Scheme)
		}
		return nil
	},
}

// jwksFetcher reads an issuer's JSON Web Key Set over HTTP.
type jwksFetcher struct{}

func (jwksFetcher) Get(url string) (*jwks.Response, []byte, error) {
	resp, err := jwksClient.Get(url)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, nil, fmt.Errorf("%s answered %s", url, resp.Status)
	}
	switch kind, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type")); kind {
	case "application/json", "application/jwk-set+json", "application/jwk+json":
	default:
		return nil, nil, fmt.Errorf("%s answered content type %q", url, kind)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, jwksMaxBytes+1))
	if err != nil {
		return nil, nil, err
	}
	if len(body) > jwksMaxBytes {
		return nil, nil, fmt.Errorf("%s answered more than %d bytes", url, jwksMaxBytes)
	}
	keys := &jwks.Response{}
	if err := json.Unmarshal(body, keys); err != nil {
		return nil, nil, fmt.Errorf("%s: %w", url, err)
	}
	if keys.Keys == nil {
		return nil, nil, fmt.Errorf("%s answered no key set", url)
	}
	return keys, body, nil
}
